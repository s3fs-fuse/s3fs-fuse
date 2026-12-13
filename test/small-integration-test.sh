#!/bin/bash
#
# s3fs - FUSE-based file system backed by Amazon S3
#
# Copyright 2007-2008 Randy Rizun <rrizun@gmail.com>
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
#

#
# Test s3fs-fuse file system operations with
#

set -o errexit
set -o pipefail

source integration-test-common.sh

CACHE_DIR="/tmp/s3fs-cache"
rm -rf "${CACHE_DIR}"
mkdir "${CACHE_DIR}"

source test-utils.sh

#reserve 200MB for data cache
FAKE_FREE_DISK_SIZE=200
ENSURE_DISKFREE_SIZE=10

# set up client-side encryption keys
head -c 32 < /dev/urandom > /tmp/ssekey.bin
base64 < /tmp/ssekey.bin > /tmp/ssekey
openssl md5 -binary < /tmp/ssekey.bin | base64 > /tmp/ssekeymd5
chmod 600 /tmp/ssekey /tmp/ssekey.bin /tmp/ssekeymd5

export CACHE_DIR
export ENSURE_DISKFREE_SIZE
export FAKE_FREE_DISK_SIZE
# [NOTE]
# With allow_other, other users can use the mount, as the pjdfstest
# permission tests need, and s3fs specifies default_permissions.  An
# ordinary user may specify allow_other only if /etc/fuse.conf permits it,
# so it is added to one flag set only when the tests run as root, as on CI.
#
ALLOW_OTHER_OPT=""
if [ "$(id -u)" -eq 0 ]; then
    ALLOW_OTHER_OPT=" -o allow_other"
fi

if [ -n "${ALL_TESTS}" ]; then
    FLAGS=(
        "use_cache=${CACHE_DIR} -o ensure_diskfree=${ENSURE_DISKFREE_SIZE} -o fake_diskfree=${FAKE_FREE_DISK_SIZE} -o use_xattr -o update_parent_dir_stat -o max_dirty_data=50"  # max_dirty_data at its minimum to exercise mid-write flushes
        compat_dir
        enable_content_md5
        disable_noobj_cache
        "max_stat_cache_size=100 -o max_thread_count=1"  # one worker deadlocks if a worker waits for another request
        nocopyapi
        nomultipart
        sigv2
        "sigv4${ALLOW_OTHER_OPT}"
        "singlepart_copy_limit=10 -o multipart_copy_size=10"  # limit sizes to exercise multipart copy code paths
        use_sse
        use_sse=custom:/tmp/ssekey
        "use_cache=${CACHE_DIR} -o ensure_diskfree=${ENSURE_DISKFREE_SIZE} -o fake_diskfree=${FAKE_FREE_DISK_SIZE} -o streamupload"
        hard_remove  # exercise null-path file handle operations
    )
else
    FLAGS=(
        sigv4
    )
fi

start_s3proxy

if ! s3_head "${TEST_BUCKET_1}"; then
    s3_mb "${TEST_BUCKET_1}"
fi

# Regression test for the bucket check at startup: mounting a bucket
# that does not exist must fail promptly instead of retrying forever.
function test_mount_nonexistent_bucket {
    echo "testing mount of nonexistent bucket"

    local bucket="s3fs-nonexistent-bucket-$$"
    local mountpoint="nonexistent-bucket-mountpoint"
    local logfile="nonexistent-bucket-s3fs.log"

    if [ -n "${PUBLIC}" ]; then
        local AUTH_OPT="-o public_bucket=1"
    elif [ -n "${S3FS_PROFILE}" ]; then
        local AUTH_OPT="-o profile=${S3FS_PROFILE}"
    else
        local AUTH_OPT="-o passwd_file=${S3FS_CREDENTIALS_FILE}"
    fi

    mkdir -p "${mountpoint}"

    # shellcheck disable=SC2086
    CURL_CA_BUNDLE="${S3PROXY_CACERT_FILE}" "${S3FS}" "${bucket}" "${mountpoint}" \
        -o use_path_request_style \
        -o url="${S3_URL}" \
        -o region="${S3_ENDPOINT}" \
        ${AUTH_OPT} \
        -o dbglevel="${DBGLEVEL:=info}" \
        -o retries=3 \
        -f > "${logfile}" 2>&1 &
    local pid=$!

    # s3fs must exit on its own; give it 30 seconds before declaring a hang
    local rc=""
    for _ in $(seq 300); do
        if ! kill -0 "${pid}" 2>/dev/null; then
            rc=0
            wait "${pid}" || rc=$?
            break
        fi
        sleep 0.1
    done

    if [ -z "${rc}" ]; then
        kill -9 "${pid}" 2>/dev/null || true
        fusermount3 -u "${mountpoint}" 2>/dev/null || umount "${mountpoint}" 2>/dev/null || true
        cat "${logfile}"
        echo "s3fs did not exit after mounting nonexistent bucket: ${bucket}"
        return 1
    fi
    if [ "${rc}" -eq 0 ]; then
        cat "${logfile}"
        echo "s3fs unexpectedly succeeded mounting nonexistent bucket: ${bucket}"
        return 1
    fi
    if ! grep -q "Bucket or directory not found" "${logfile}"; then
        cat "${logfile}"
        echo "s3fs did not report a missing bucket: ${bucket}"
        return 1
    fi

    rm -f "${logfile}"
    rmdir "${mountpoint}"
}

test_mount_nonexistent_bucket

# Audit how many S3 requests each common file system operation issues, so
# that a change which adds requests fails here instead of slowing every user
# down unnoticed.  When a change reduces requests or must add them, update
# the expected counts below; the failure output lists each request.
#
# This uses its own mount with the default stat cache lifetime, so cached
# lookups are not refetched while the test runs and the counts do not
# depend on timing.  curldbg writes each request line to the log file
# before the request completes, so the log holds every request of an
# operation by the time it returns.
function test_request_counts {
    echo "testing the number of S3 requests for each file system operation"

    # fuse-t on macOS mounts over NFS and issues its own lookups.
    if [ "$(uname)" = "Darwin" ]; then
        return 0
    fi

    local mountpoint="request-count-mountpoint"
    local logfile="${PWD}/request-count-s3fs.log"
    local dir="request-count-$$"
    local d="${mountpoint}/${dir}"
    local failed=0

    if [ -n "${PUBLIC}" ]; then
        local AUTH_OPT="-o public_bucket=1"
    elif [ -n "${S3FS_PROFILE}" ]; then
        local AUTH_OPT="-o profile=${S3FS_PROFILE}"
    else
        local AUTH_OPT="-o passwd_file=${S3FS_CREDENTIALS_FILE}"
    fi

    mkdir -p "${mountpoint}"
    rm -f "${logfile}"

    # shellcheck disable=SC2086
    CURL_CA_BUNDLE="${S3PROXY_CACERT_FILE}" "${S3FS}" "${TEST_BUCKET_1}" "${mountpoint}" \
        -o use_path_request_style \
        -o url="${S3_URL}" \
        -o region="${S3_ENDPOINT}" \
        ${AUTH_OPT} \
        -o use_xattr \
        -o multipart_size=5 \
        -o curldbg \
        -o logfile="${logfile}" \
        -f &
    local pid=$!
    if ! retry 200 grep -q "${mountpoint}" /proc/mounts; then
        kill "${pid}" 2>/dev/null || true
        cat "${logfile}"
        return 1
    fi

    # Look up the mount root, so that the first operation does not count
    # it.  Desktop sessions also probe a new mount for files like
    # autorun.inf, so wait until the log stops growing to not count these.
    stat "${mountpoint}" > /dev/null
    local size=-1
    while [ "${size}" != "$(wc -c < "${logfile}")" ]; do
        size=$(wc -c < "${logfile}")
        sleep 1
    done

    # Run a command and compare the requests that it issued, summarized as
    # the number of each method in name order, with the expected summary.
    function check_requests {
        local expected="$1"
        shift
        local offset
        offset=$(($(wc -c < "${logfile}") + 1))
        "$@" > /dev/null
        local requests
        requests=$(tail -c "+${offset}" "${logfile}" | sed -n -E 's/.*\[CURL DBG\] > ([A-Z]+) ([^ ]*) .*/\1 \2/p')
        local actual
        actual=$(echo "${requests}" | awk 'NF { print $1 }' | sort | uniq -c | awk '{ printf "%s%s=%s", sep, $2, $1; sep = " " }')
        if [ "${actual:-none}" != "${expected}" ]; then
            echo "unexpected requests for: $*"
            echo "  expected: ${expected}"
            echo "  actual:   ${actual:-none}"
            awk '{ print "    " $0 }' <<< "${requests}"
            failed=1
        fi
    }

    # Each count depends on what the earlier operations left in the stat
    # cache, so keep the order.
    #
    # The counts also depend on the system calls that each command makes,
    # which differ between GNU coreutils and the uutils coreutils that
    # newer Ubuntu releases ship.  So create files with shell redirection
    # rather than touch or dd, which may also truncate or set times, use
    # touch -c so that GNU touch does not open the file, and do not leave
    # a dangling symlink, whose target uutils ls looks up.
    check_requests "GET=1 HEAD=2 PUT=1" mkdir "${d}"
    check_requests "none" stat "${d}"
    check_requests "GET=1 HEAD=4 PUT=1" sh -c ": > '${d}/empty'"
    check_requests "GET=1 HEAD=3 PUT=2" sh -c "echo hello > '${d}/small'"
    check_requests "none" stat "${d}/small"
    check_requests "GET=1 HEAD=1" cat "${d}/small"
    check_requests "HEAD=2 PUT=2" sh -c "echo again > '${d}/small'"
    check_requests "GET=1 HEAD=2 PUT=1" sh -c "echo more >> '${d}/small'"
    check_requests "GET=1 HEAD=1 PUT=1" truncate -s 3 "${d}/small"
    check_requests "HEAD=1 PUT=1" chmod 600 "${d}/small"
    check_requests "HEAD=1 PUT=1" touch -c -m -d @1000000000 "${d}/small"
    check_requests "HEAD=1 PUT=1" set_xattr user.key value "${d}/small"
    check_requests "HEAD=1" get_xattr user.key "${d}/small"
    check_requests "GET=1 HEAD=2 PUT=1" ln -s empty "${d}/link"
    check_requests "none" readlink "${d}/link"
    check_requests "DELETE=1 GET=2 HEAD=2 PUT=1" mv "${d}/small" "${d}/renamed"
    check_requests "GET=1 HEAD=2" test ! -e "${d}/missing"
    check_requests "GET=2 HEAD=3" ls -l "${d}"
    # An object that another client wrote, so not in the stat cache
    echo hello | s3_cp "${TEST_BUCKET_1}/${dir}/external"
    check_requests "HEAD=1" stat "${d}/external"
    check_requests "GET=1 HEAD=1" cat "${d}/external"
    # Larger than multipart_size, so a multipart upload
    check_requests "GET=1 HEAD=3 POST=2 PUT=3" sh -c "head -c 12582912 /dev/zero > '${d}/large'"
    check_requests "GET=1 HEAD=2 PUT=1" mkdir "${d}/sub"
    check_requests "DELETE=1 GET=5 HEAD=4 PUT=1" mv "${d}/sub" "${d}/sub2"
    check_requests "DELETE=1 GET=2 HEAD=1" rmdir "${d}/sub2"
    check_requests "DELETE=5" rm "${d}/renamed" "${d}/empty" "${d}/link" "${d}/external" "${d}/large"
    check_requests "DELETE=1 GET=2 HEAD=1" rmdir "${d}"

    fusermount3 -u "${mountpoint}" 2>/dev/null || umount "${mountpoint}"
    local rc=0
    wait "${pid}" || rc=$?
    rmdir "${mountpoint}"
    if [ "${rc}" -ne 0 ]; then
        cat "${logfile}"
        echo "s3fs exited with status ${rc}"
        return 1
    fi
    if [ "${failed}" -ne 0 ]; then
        return 1
    fi
    rm -f "${logfile}"
}

test_request_counts

for flag in "${FLAGS[@]}"; do
    echo "testing s3fs flag: ${flag}"

    # When testing use_sse=custom, tell the raw request helpers the key
    # file, so that they can read what the mount encrypts.
    case "${flag}" in
        *use_sse=custom:*)
            S3FS_SSE_CUSTOM_KEYFILE="${flag#*use_sse=custom:}"
            export S3FS_SSE_CUSTOM_KEYFILE="${S3FS_SSE_CUSTOM_KEYFILE%% *}"
            ;;
        *)
            unset S3FS_SSE_CUSTOM_KEYFILE
            ;;
    esac

    # shellcheck disable=SC2086
    start_s3fs -o ${flag}

    ./integration-test-main.sh

    stop_s3fs
done

stop_s3proxy

echo "$0: tests complete."

#
# Local variables:
# tab-width: 4
# c-basic-offset: 4
# End:
# vim600: expandtab sw=4 ts=4 fdm=marker
# vim<600: expandtab sw=4 ts=4
#
