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
# Common code for starting an s3fs-fuse mountpoint and an S3Proxy instance
# to run tests against S3Proxy locally.
#
# To run against an Amazon S3 or other S3 provider, specify the following
# environment variables:
#
# S3FS_CREDENTIALS_FILE=keyfile      s3fs format key file
# S3FS_PROFILE=name                  s3fs profile to use (overrides key file)
# TEST_BUCKET_1=bucketname           Name of bucket to use
# S3PROXY_BINARY=""                  Specify empty string to skip S3Proxy start
# S3_URL="https://s3.amazonaws.com"  Specify Amazon AWS as the S3 provider
# S3_ENDPOINT="us-east-1"            Specify region
# TMPDIR="/var/tmp"                  Set to use a temporary directory different
#                                    from /var/tmp
# CHAOS_HTTP_PROXY=1                 Test proxy(environment) by CHAOS HTTP PROXY
# CHAOS_HTTP_PROXY_OPT=1             Test proxy(option) by CHAOS HTTP PROXY
#
# Example of running against Amazon S3 using a bucket named "bucket":
#
# S3FS_CREDENTIALS_FILE=keyfile TEST_BUCKET_1=bucket S3PROXY_BINARY="" S3_URL="https://s3.amazonaws.com" ./small-integration-test.sh
#
# To change the s3fs-fuse debug level:
#
#    DBGLEVEL=debug ./small-integration-test.sh
#
# To stop and wait after the mount point is up for manual interaction. This allows you to
# explore the mounted file system exactly as it would have been started for the test case
#
#    INTERACT=1 DBGLEVEL=debug ./small-integration-test.sh
#
# Run all of the tests from the makefile
#
#    S3FS_CREDENTIALS_FILE=keyfile TEST_BUCKET_1=bucket S3PROXY_BINARY="" S3_URL="https://s3.amazonaws.com" make check
#
# Run the tests with request auth turned off in both S3Proxy and s3fs-fuse.  This can be
# useful for poking around with plain old curl
#
#    PUBLIC=1 INTERACT=1 ./small-integration-test.sh
#
# A valgrind tool can be specified
# eg: VALGRIND="--tool=memcheck --leak-check=full" ./small-integration-test.sh

set -o errexit
set -o pipefail

S3FS=../src/s3fs

# Allow these defaulted values to be overridden
#
# [NOTE]
# CHAOS HTTP PROXY does not support HTTPS.
#
if [ -z "${CHAOS_HTTP_PROXY}" ] && [ -z "${CHAOS_HTTP_PROXY_OPT}" ]; then
    # Default to S3Proxy's HTTP listener (port 8081). The HTTPS listener
    # on 8080 is still up; override S3_URL to use it if needed.
    : "${S3_URL:="http://127.0.0.1:8081"}"
else
    : "${S3_URL:="http://127.0.0.1:8080"}"
fi
: "${S3_ENDPOINT:="us-east-1"}"
: "${S3FS_CREDENTIALS_FILE:="passwd-s3fs"}"
: "${TEST_BUCKET_1:="s3fs-integration-test"}"
: "${TEST_BUCKET_LARGE:="s3fs-integration-test-large"}"

export TEST_BUCKET_1
export TEST_BUCKET_LARGE
export S3_URL
export S3_ENDPOINT
export S3PROXY_CACERT_FILE
TEST_SCRIPT_DIR=$(pwd)
export TEST_SCRIPT_DIR
export TEST_BUCKET_MOUNT_POINT_1=${TEST_BUCKET_1}

S3PROXY_VERSION="4.3.0"
S3PROXY_HASH="b3142e1af25654ff68c41d2e7b10d6821e099ffa0690c184e1257497f51229f9"
S3PROXY_BINARY="${S3PROXY_BINARY-"s3proxy-${S3PROXY_VERSION}"}"

CHAOS_HTTP_PROXY_VERSION="1.1.0"
CHAOS_HTTP_PROXY_HASH="9ad1b9ac6569e99b2db3e7edfdd78fae0ea5c83069beccdf6bceebc848add2e7"
CHAOS_HTTP_PROXY_BINARY="chaos-http-proxy-${CHAOS_HTTP_PROXY_VERSION}"

PJDFSTEST_HASH="c711b5f6b666579846afba399a998f74f60c488b"

if [ ! -f "$S3FS_CREDENTIALS_FILE" ]
then
    echo "Missing credentials file: ${S3FS_CREDENTIALS_FILE}"
    exit 1
fi
chmod 600 "${S3FS_CREDENTIALS_FILE}"

if [ -z "${S3FS_PROFILE}" ]; then
    AWS_ACCESS_KEY_ID=$(cut -d: -f1 "${S3FS_CREDENTIALS_FILE}")
    export AWS_ACCESS_KEY_ID

    AWS_SECRET_ACCESS_KEY=$(cut -d: -f2 "${S3FS_CREDENTIALS_FILE}")
    export AWS_SECRET_ACCESS_KEY
fi

if [ ! -d "${TEST_BUCKET_MOUNT_POINT_1}" ]; then
    mkdir -p "${TEST_BUCKET_MOUNT_POINT_1}"
fi

# This function execute the function parameters $1 times
# before giving up, with 0.1 second delays.
function retry {
    local N="$1"
    shift
    local rc=0
    for _ in $(seq "${N}"); do
        echo "Trying: $*"
        # [NOTE]
        # These scripts run with "set -o errexit", so the command must not
        # be evaluated as a plain simple command: when it failed the shell
        # ended here, instead of the loop trying it again.  The retries
        # therefore only worked where the caller suppressed errexit itself,
        # such as the "|| exit 1" in start_s3fs, and not where retry was
        # called on its own, as in stop_s3fs.
        #
        rc=0
        # shellcheck disable=SC2068,SC2294
        eval $@ || rc=$?
        if [ "${rc}" -eq 0 ]; then
            break
        fi
        sleep 0.1
        echo "Retrying: $*"
    done

    if [ "${rc}" -ne 0 ]; then
        echo "timeout waiting for $*"
    fi
    return "${rc}"
}

# Proxy is not started if S3PROXY_BINARY is an empty string
# PUBLIC unset: use s3proxy.conf
# PUBLIC=1:     use s3proxy-noauth.conf (no request signing)
#
function start_s3proxy {
    if [ -n "${PUBLIC}" ]; then
        local S3PROXY_CONFIG="s3proxy-noauth.conf"
    else
        if [ -z "${CHAOS_HTTP_PROXY}" ] && [ -z "${CHAOS_HTTP_PROXY_OPT}" ]; then
            local S3PROXY_CONFIG="s3proxy.conf"
        else
            local S3PROXY_CONFIG="s3proxy_http.conf"
        fi
    fi

    if [ -n "${S3PROXY_BINARY}" ]
    then
        if [ ! -e "${S3PROXY_BINARY}" ]; then
            curl "https://github.com/gaul/s3proxy/releases/download/s3proxy-${S3PROXY_VERSION}/s3proxy" \
                --fail --location --silent --output "/tmp/${S3PROXY_BINARY}"
            echo "$S3PROXY_HASH" "/tmp/${S3PROXY_BINARY}" | "${SHA256SUM_BIN}" --check
            mv "/tmp/${S3PROXY_BINARY}" "${S3PROXY_BINARY}"
            chmod +x "${S3PROXY_BINARY}"
        fi

        # generate self-signed SSL certificate
        #
        # [NOTE]
        # The PROXY test is HTTP only, so do not create CA certificates.
        #
        if [ -z "${CHAOS_HTTP_PROXY}" ] && [ -z "${CHAOS_HTTP_PROXY_OPT}" ]; then
            S3PROXY_CACERT_FILE="/tmp/keystore.pem"
            rm -f /tmp/keystore.jks "${S3PROXY_CACERT_FILE}"
            printf 'password\npassword\n\n\n\n\n\n\ny' | keytool -genkey -keystore /tmp/keystore.jks -keyalg RSA -keysize 2048 -validity 365 -ext SAN=IP:127.0.0.1
            echo password | keytool -exportcert -keystore /tmp/keystore.jks -rfc -file "${S3PROXY_CACERT_FILE}"
        else
            S3PROXY_CACERT_FILE=""
        fi

        # Most tests use the in-memory store, which has no limits on name
        # length and supports server-side encryption.  TEST_BUCKET_LARGE
        # is kept in files instead.  S3Proxy leaves runs of zeros as holes,
        # so a large object of zeros costs neither memory nor disk space.
        # The second configuration differs only in its store, as S3Proxy
        # requires.
        S3PROXY_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/s3proxy-XXXXXX")
        mkdir "${S3PROXY_TMPDIR}/blobs"
        {
            grep -v '^jclouds\.' "${S3PROXY_CONFIG}"
            echo "jclouds.provider=filesystem"
            echo "jclouds.filesystem.basedir=${S3PROXY_TMPDIR}/blobs"
            echo "s3proxy.bucket-locator.1=${TEST_BUCKET_LARGE}"
        } > "${S3PROXY_TMPDIR}/filesystem.conf"

        java -jar "${S3PROXY_BINARY}" \
            --properties "${S3PROXY_CONFIG}" \
            --properties "${S3PROXY_TMPDIR}/filesystem.conf" &
        S3PROXY_PID=$!

        # wait for S3Proxy to start
        wait_for_port 8080 || exit 1
    fi

    if [ -n "${CHAOS_HTTP_PROXY}" ] || [ -n "${CHAOS_HTTP_PROXY_OPT}" ]; then
        if [ ! -e "${CHAOS_HTTP_PROXY_BINARY}" ]; then
            curl "https://github.com/bouncestorage/chaos-http-proxy/releases/download/chaos-http-proxy-${CHAOS_HTTP_PROXY_VERSION}/chaos-http-proxy" \
                --fail --location --silent --output "/tmp/${CHAOS_HTTP_PROXY_BINARY}"
            echo "$CHAOS_HTTP_PROXY_HASH" "/tmp/${CHAOS_HTTP_PROXY_BINARY}" | "${SHA256SUM_BIN}" --check
            mv "/tmp/${CHAOS_HTTP_PROXY_BINARY}" "${CHAOS_HTTP_PROXY_BINARY}"
            chmod +x "${CHAOS_HTTP_PROXY_BINARY}"
        fi

        java -jar "${CHAOS_HTTP_PROXY_BINARY}" --properties chaos-http-proxy.conf &
        CHAOS_HTTP_PROXY_PID=$!

        # wait for Chaos HTTP Proxy to start
        wait_for_port 1080 || exit 1
    fi

    if [ ! -d "pjd-pjdfstest-${PJDFSTEST_HASH:0:7}" ]; then
        curl "https://api.github.com/repos/pjd/pjdfstest/tarball/${PJDFSTEST_HASH}" \
            --fail --location --silent --output /tmp/pjdfstest.tar.gz
        tar zxf /tmp/pjdfstest.tar.gz
        rm -f /tmp/pjdfstest.tar.gz

        rm -f pjdfstest
        ln -s "pjd-pjdfstest-${PJDFSTEST_HASH:0:7}" pjdfstest

        (cd pjdfstest && autoreconf -ifs && ./configure && make)
    fi
}

function stop_s3proxy {
    if [ -n "${S3PROXY_PID}" ]
    then
        kill "${S3PROXY_PID}"
        wait "${S3PROXY_PID}" || true
        S3PROXY_PID=""
    fi
    if [ -n "${S3PROXY_TMPDIR}" ]
    then
        rm -rf "${S3PROXY_TMPDIR}"
        S3PROXY_TMPDIR=""
    fi

    if [ -n "${CHAOS_HTTP_PROXY_PID}" ]
    then
        kill "${CHAOS_HTTP_PROXY_PID}"
    fi
}

# Mount the bucket, function arguments passed to s3fs in addition to
# a set of common arguments.
function start_s3fs {
    # Public bucket if PUBLIC is set
    if [ -n "${PUBLIC}" ]; then
        local AUTH_OPT="-o public_bucket=1"
    elif [ -n "${S3FS_PROFILE}" ]; then
        local AUTH_OPT="-o profile=${S3FS_PROFILE}"
    else
        local AUTH_OPT="-o passwd_file=${S3FS_CREDENTIALS_FILE}"
    fi

    # If VALGRIND is set, pass it as options to valgrind.
    # start valgrind-listener in another shell.
    # eg: VALGRIND="--tool=memcheck --leak-check=full" ./small-integration-test.sh
    # Start valgrind-listener (default port is 1500)
    if [ -n "${VALGRIND}" ]; then
        VALGRIND_EXEC="valgrind ${VALGRIND} --log-socket=127.0.1.1"
    fi

    # On OSX only, turn off creation and reference of spotlight index.
    # (Leaving spotlight ON will result in a lot of wasted requests,
    # which will affect test execution time)
    #
    local DIRECT_IO_OPT=""
    if [ "$(uname)" = "Darwin" ]; then
       # Skip sudo when indexing is already disabled, e.g., non-interactive runs
       if grep -q -i 'enabled' <<< "$(mdutil -a -s)"; then
           sudo mdutil -a -i off
       fi
    fi

    # Set environment variables or options for proxy.
    # And the PROXY test is HTTP only and does not set CA certificates.
    #
    if [ -n "${CHAOS_HTTP_PROXY}" ]; then
        export http_proxy="127.0.0.1:1080"
        S3FS_HTTP_PROXY_OPT=""
    elif [ -n "${CHAOS_HTTP_PROXY_OPT}" ]; then
        S3FS_HTTP_PROXY_OPT="-o proxy=http://127.0.0.1:1080"
    else
        S3FS_HTTP_PROXY_OPT=""
    fi

    # [NOTE]
    # For macos fuse-t, we need to specify the "noattrcache" option to
    # disable the attribute cache in the FUSE-T NFS server.  It does not
    # disable the attribute cache in the macOS NFS client yet.
    # https://github.com/macos-fuse-t/fuse-t/issues/134
    #
    if [ "$(uname)" = "Darwin" ]; then
        local FUSE_T_ATTRCACHE_OPT="-o noattrcache"
    else
        local FUSE_T_ATTRCACHE_OPT=""
    fi

    # [NOTE]
    # On macOS we may get a VERIFY error for the self-signed certificate used by s3proxy.
    # We can specify NO_CHECK_CERT=1 to avoid this.
    #
    if [ -n "${NO_CHECK_CERT}" ] && [ "${NO_CHECK_CERT}" -eq 1 ]; then
        local NO_CHECK_CERT_OPT="-o no_check_certificate"
    else
        local NO_CHECK_CERT_OPT=""
    fi

    # Common s3fs options:
    #
    # TODO: Allow all these options to be overridden with env variables
    #
    # use_path_request_style
    #     The test env doesn't have virtual hosts
    # $AUTH_OPT
    #     Will be either "-o public_bucket=1"
    #                     or
    #     "-o passwd_file=${S3FS_CREDENTIALS_FILE}"
    # dbglevel
    #     error by default.  override with DBGLEVEL env variable
    # -f
    #     Keep s3fs in foreground instead of daemonizing
    #

    # [NOTE]
    # Record the free space(MB) of the cache file system just before
    # mounting: s3fs snapshots the same value at startup to compute the
    # fake_diskfree offset, and tests exercising fake_diskfree need this
    # baseline to size their disk consumption.
    #
    if [ -n "${CACHE_DIR:-}" ] && [ -d "${CACHE_DIR:-}" ]; then
        read -r _ _ _ CACHE_AVAIL_AT_MOUNT _ < <(BLOCKSIZE=$((1024 * 1024)) df "${CACHE_DIR}" | tail -n 1)
        export CACHE_AVAIL_AT_MOUNT
    fi

    # [NOTE]
    # The subshell below waits for s3fs and records its exit status in
    # this file, which stop_s3fs checks.  s3fs runs in the background of
    # a subshell, so this shell can not wait for it directly.  Without
    # this, the errors that Valgrind and the sanitizers report by exit
    # status, such as memory leaks found at exit, would go unnoticed.
    #
    S3FS_EXIT_STATUS_FILE="${PWD}/s3fs-exit-status"
    rm -f "${S3FS_EXIT_STATUS_FILE}"

    # subshell with set -x to log exact invocation of s3fs-fuse
    # shellcheck disable=SC2086
    (
        set -x
        CURL_CA_BUNDLE="${S3PROXY_CACERT_FILE}" \
            ${VALGRIND_EXEC} \
            ${S3FS} \
            ${TEST_BUCKET_1} \
            ${TEST_BUCKET_MOUNT_POINT_1} \
            -o use_path_request_style \
            -o url="${S3_URL}" \
            -o region="${S3_ENDPOINT}" \
            -o use_xattr=1 \
            -o enable_unsigned_payload \
            ${AUTH_OPT} \
            ${DIRECT_IO_OPT} \
            ${S3FS_HTTP_PROXY_OPT} \
            ${NO_CHECK_CERT_OPT} \
            ${FUSE_T_ATTRCACHE_OPT} \
            -o stat_cache_expire=1 \
            -o stat_cache_interval_expire=1 \
            -o dbglevel="${DBGLEVEL:=info}" \
            -o insecure_logging \
            -o no_time_stamp_msg \
            -o retries=3 \
            -f \
            "${@}" &
        echo $! >&3
        { set +x; } 2>/dev/null
        rc=0
        wait $! || rc=$?
        echo "${rc}" > "${S3FS_EXIT_STATUS_FILE}"
    ) 3>pid | awk '{print "s3fs: " $0; fflush()}' &
    # Poll for the pid file rather than sleeping a fixed second.
    for _ in $(seq 50); do
        [ -s pid ] && break
        sleep 0.1
    done
    S3FS_PID=$(<pid)
    export S3FS_PID
    rm -f pid

    if [ "$(uname)" = "Darwin" ]; then
        local TRYCOUNT=0
        local MAX_TRIES=$(( ${RETRIES:=20} * 10 ))
        while [ "${TRYCOUNT}" -le "${MAX_TRIES}" ]; do
            _DF_RESULT=$(df 2>/dev/null)
            if grep -q "${TEST_BUCKET_MOUNT_POINT_1}" <<< "${_DF_RESULT}"; then
                break;
            fi
            sleep 0.1
            TRYCOUNT=$((TRYCOUNT + 1))
        done
        if [ "${TRYCOUNT}" -gt "${MAX_TRIES}" ]; then
            echo "Waited ${RETRIES} seconds, but it could not be mounted."
            exit 1
        fi
    else
        retry "$(( ${RETRIES:=20} * 10 ))" grep -q "${TEST_BUCKET_MOUNT_POINT_1}" /proc/mounts || exit 1
    fi

    # Quick way to start system up for manual testing with options under test
    if [[ -n "${INTERACT}" ]]; then
        echo "Mountpoint ${TEST_BUCKET_MOUNT_POINT_1} is ready"
        echo "control-C to quit"
        sleep infinity
        exit 0
    fi
}

function stop_s3fs {
    # Retry in case file system is in use
    if [ "$(uname)" = "Darwin" ]; then
        if grep -q "${TEST_BUCKET_MOUNT_POINT_1}" <<< "$(df)"; then
            retry 100 df "|" grep -q "${TEST_BUCKET_MOUNT_POINT_1}" "&&" umount "${TEST_BUCKET_MOUNT_POINT_1}"
        fi
    else
        # [NOTE]
        # Prefer umount over "fusermount3 -u" when running as root, which is
        # how the CI containers run.  Ubuntu 26.04 ships an AppArmor profile
        # for fusermount3 which denies the unmount with EACCES, even in a
        # privileged container, because the profile is attached to the binary
        # by path.  Mounting is unaffected, since libfuse mounts with mount(2)
        # from the process itself when it is root and never runs fusermount3,
        # so the tests all pass and only the unmount fails.
        #
        # umount needs privileges which an ordinary user does not have, so
        # they keep using fusermount3.
        #
        if grep -q "${TEST_BUCKET_MOUNT_POINT_1}" /proc/mounts; then
            if [ "$(id -u)" -eq 0 ]; then
                retry 100 grep -q "${TEST_BUCKET_MOUNT_POINT_1}" /proc/mounts "&&" umount "${TEST_BUCKET_MOUNT_POINT_1}"
            else
                retry 100 grep -q "${TEST_BUCKET_MOUNT_POINT_1}" /proc/mounts "&&" fusermount3 -u "${TEST_BUCKET_MOUNT_POINT_1}"
            fi
        fi
    fi

    # Wait for s3fs to exit and check its exit status.  This is skipped
    # when s3fs was not started or its status was already checked, as
    # when the exit handler runs after the tests have stopped s3fs.
    if [ -n "${S3FS_EXIT_STATUS_FILE:-}" ]; then
        local EXIT_STATUS_FILE="${S3FS_EXIT_STATUS_FILE}"
        unset S3FS_EXIT_STATUS_FILE

        if ! retry "$(( ${RETRIES:=20} * 10 ))" test -s "${EXIT_STATUS_FILE}"; then
            echo "s3fs did not exit after unmounting ${TEST_BUCKET_MOUNT_POINT_1}"
            return 1
        fi
        local EXIT_STATUS; EXIT_STATUS=$(<"${EXIT_STATUS_FILE}")
        rm -f "${EXIT_STATUS_FILE}"

        # [NOTE]
        # On FUSE-T, a file system started by fuse_main() never exits
        # with status 0 when it is unmounted.  The session loop returns an
        # error, which fuse_main() reports as status 8.  fuse_main() then
        # restores the default SIGPIPE action and calls fuse_unmount(),
        # which raises SIGPIPE, so s3fs is killed with status 141.  It
        # exits with status 8 only if it ignores SIGPIPE.
        #
        if [ "$(uname)" = "Darwin" ]; then
            case "${EXIT_STATUS}" in
                8|141) EXIT_STATUS=0 ;;
            esac
        fi
        if [ "${EXIT_STATUS}" -ne 0 ]; then
            echo "s3fs exited with status ${EXIT_STATUS}"
            return 1
        fi
    fi
}

# trap handlers do not stack.  If a test sets its own, the new handler should call common_exit_handler
function common_exit_handler {
    stop_s3fs || true
    stop_s3proxy
}
trap common_exit_handler EXIT

#
# Local variables:
# tab-width: 4
# c-basic-offset: 4
# End:
# vim600: expandtab sw=4 ts=4 fdm=marker
# vim<600: expandtab sw=4 ts=4
#
