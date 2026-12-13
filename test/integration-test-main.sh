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

set -o errexit
set -o pipefail

source test-utils.sh

function test_create_empty_file {
    describe "Testing creating an empty file ..."

    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"

    touch "${TEST_TEXT_FILE}"

    check_file_size "${TEST_TEXT_FILE}" 0

    s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}"

    rm_test_file
}

function test_append_file {
    describe "Testing append to file ..."
    local TEST_INPUT="echo ${TEST_TEXT} to ${TEST_TEXT_FILE}"

    # Write a small test file
    for x in $(seq 1 "${TEST_TEXT_FILE_LENGTH}"); do
        echo "${TEST_INPUT}"
    done > "${TEST_TEXT_FILE}"

    check_file_size "${TEST_TEXT_FILE}" $((TEST_TEXT_FILE_LENGTH * $((${#TEST_INPUT} + 1)) ))

    rm_test_file
}

function test_truncate_file {
    describe "Testing truncate file ..."
    # Write a small test file
    echo "${TEST_TEXT}" > "${TEST_TEXT_FILE}"

    # Truncate file to 0 length.  This should trigger open(path, O_RDWR | O_TRUNC...)
    : > "${TEST_TEXT_FILE}"

    check_file_size "${TEST_TEXT_FILE}" 0

    rm_test_file
}

function test_read_after_flush {
    describe "Testing read after a flush of the same file ..."
    echo "${TEST_TEXT}" > "${TEST_TEXT_FILE}"

    # [NOTE]
    # The shell opens the file, duplicates the descriptor to stdin and
    # closes the original.  That close is a flush, which drops the stat
    # cache entry of the file, so the read that follows has to look up
    # the headers of the object again.  When a thread pool worker did
    # that, it waited for a HEAD request queued in the same pool, which
    # deadlocked the pool when every worker did so, as one worker does
    # with max_thread_count=1.
    # A process which waits for a read that s3fs never answers cannot be
    # killed, so read in the background and fail if it does not finish.
    #
    local OUTPUT_FILE="${TEMP_DIR}/${TEST_TEXT_FILE}"
    cat < "${TEST_TEXT_FILE}" > "${OUTPUT_FILE}" &
    local READ_PID=$!
    for _ in $(seq 600); do
        if ! kill -0 "${READ_PID}" 2> /dev/null; then
            break
        fi
        sleep 0.1
    done
    if kill -0 "${READ_PID}" 2> /dev/null; then
        echo "read after flush did not finish within 60 seconds"
        return 1
    fi
    wait "${READ_PID}"

    local CONTENT
    CONTENT=$(cat "${OUTPUT_FILE}")
    rm -f "${OUTPUT_FILE}"
    if [ "${CONTENT}" != "${TEST_TEXT}" ]; then
        echo "read after flush returned \"${CONTENT}\" instead of \"${TEST_TEXT}\""
        return 1
    fi

    rm_test_file
}

function test_truncate_upload {
    describe "Testing truncate file for uploading ..."

    # This file size uses multipart, mix upload when uploading.
    # We will test these cases.

    rm_test_file "${BIG_FILE}"

    "${TRUNCATE_BIN}" "${BIG_FILE}" -s "${BIG_FILE_LENGTH}"

    rm_test_file "${BIG_FILE}"
}

function test_truncate_empty_file {
    describe "Testing truncate empty file ..."
    # Write an empty test file
    touch "${TEST_TEXT_FILE}"

    # Truncate the file to 1024 length
    local t_size=1024
    "${TRUNCATE_BIN}" "${TEST_TEXT_FILE}" -s "${t_size}"

    check_file_size "${TEST_TEXT_FILE}" "${t_size}"

    rm_test_file
}

function test_truncate_shrink_file {
    describe "Testing truncate shrinking large binary file ..."

    local BIG_TRUNCATE_TEST_FILE="big-truncate-test.bin"
    local t_size=$((1024 * 1024 * 32 + 64))

    ../../junk_data $((64 * 1024 * 1024)) > "${TEMP_DIR}/${BIG_TRUNCATE_TEST_FILE}"
    cp "${TEMP_DIR}/${BIG_TRUNCATE_TEST_FILE}" "${BIG_TRUNCATE_TEST_FILE}"

    "${TRUNCATE_BIN}" "${TEMP_DIR}/${BIG_TRUNCATE_TEST_FILE}" -s "${t_size}"
    "${TRUNCATE_BIN}" "${BIG_TRUNCATE_TEST_FILE}" -s "${t_size}"

    if ! cmp "${TEMP_DIR}/${BIG_TRUNCATE_TEST_FILE}" "${BIG_TRUNCATE_TEST_FILE}"; then
       return 1
    fi

    rm -f "${TEMP_DIR}/${BIG_TRUNCATE_TEST_FILE}"
    rm_test_file "${BIG_TRUNCATE_TEST_FILE}"
}

function test_truncate_grow_file {
    describe "Testing truncate growing large binary file ..."

    local BIG_GROW_TEST_FILE="big-grow-test.bin"
    local t_size=$((1024 * 1024 * 30 + 64))

    ../../junk_data $((25 * 1024 * 1024)) > "${TEMP_DIR}/${BIG_GROW_TEST_FILE}"
    cp "${TEMP_DIR}/${BIG_GROW_TEST_FILE}" "${BIG_GROW_TEST_FILE}"

    "${TRUNCATE_BIN}" "${TEMP_DIR}/${BIG_GROW_TEST_FILE}" -s "${t_size}"
    "${TRUNCATE_BIN}" "${BIG_GROW_TEST_FILE}" -s "${t_size}"

    if ! cmp "${TEMP_DIR}/${BIG_GROW_TEST_FILE}" "${BIG_GROW_TEST_FILE}"; then
       return 1
    fi

    rm -f "${TEMP_DIR}/${BIG_GROW_TEST_FILE}"
    rm_test_file "${BIG_GROW_TEST_FILE}"
}

function test_truncate_shrink_read_file {
    describe "Testing truncate(shrink) and read file ..."

    # Initiate file size is 1024, and shrink file size is 512
    local init_size=1024
    local shrink_size=512

    # create file
    dd if=/dev/urandom of="${TEST_TEXT_FILE}" bs="${init_size}" count=1

    # truncate(shrink) file and read it before flushing
    ../../truncate_read_file "${TEST_TEXT_FILE}" "${shrink_size}"

    # check file size
    check_file_size "${TEST_TEXT_FILE}" "${shrink_size}"

    # Truncate the file to 1024 length
    local t_size=1024

    rm_test_file
}

function test_truncate_closed_file {
    describe "Testing truncate(2) on a file which is not open ..."

    # [NOTE]
    # path_truncate calls truncate(2) with a path, unlike the truncate
    # command which opens the file and calls ftruncate(2). The file is
    # not open, so s3fs must upload the resized file by itself.
    #
    printf '0123456789' > "${TEST_TEXT_FILE}"

    ../../path_truncate "${TEST_TEXT_FILE}" 4
    check_file_size "${TEST_TEXT_FILE}" 4
    cmp "${TEST_TEXT_FILE}" <(printf '0123')

    ../../path_truncate "${TEST_TEXT_FILE}" 8
    check_file_size "${TEST_TEXT_FILE}" 8
    cmp "${TEST_TEXT_FILE}" <(printf '0123\0\0\0\0')

    rm_test_file
}

function test_unlink_open_file {
    describe "Testing operations on a file which is unlinked while open ..."

    # This exercises the file handle based FUSE handlers after the file
    # has lost its path.  With -o hard_remove, FUSE passes a null path
    # to these handlers and s3fs must serve them by the pseudo fd alone
    # (see issue #2903).  Without hard_remove, FUSE hides the file with
    # a .fuse_hidden name instead.
    #
    # With hard_remove, fstat(2) may fail in libfuse itself(with ESTALE
    # since libfuse 3.12, ENOENT before that): the kernel sends GETATTR
    # without the file handle, which cannot be answered for a file
    # without a path once the kernel attribute cache has expired.
    if grep -q hard_remove <<< "$(s3fs_args)"; then
        ../../unlink_open_file "${TEST_TEXT_FILE}" allow_fstat_failure
    else
        ../../unlink_open_file "${TEST_TEXT_FILE}"
    fi

    # the file must not exist(and must not be recreated) after the last close
    if [ -e "${TEST_TEXT_FILE}" ]; then
        echo "file ${TEST_TEXT_FILE} exists after unlink and close"
        return 1
    fi
}

function test_mv_file {
    describe "Testing mv file function ..."
    # if the rename file exists, delete it
    if [ -e "${ALT_TEST_TEXT_FILE}" ]
    then
       rm "${ALT_TEST_TEXT_FILE}"
    fi

    if [ -e "${ALT_TEST_TEXT_FILE}" ]
    then
       echo "Could not delete file ${ALT_TEST_TEXT_FILE}, it still exists"
       return 1
    fi

    # create the test file again
    mk_test_file

    # save file length
    local ALT_TEXT_LENGTH; ALT_TEXT_LENGTH=$(wc -c < "${TEST_TEXT_FILE}")

    #rename the test file
    mv "${TEST_TEXT_FILE}" "${ALT_TEST_TEXT_FILE}"
    if [ ! -e "${ALT_TEST_TEXT_FILE}" ]
    then
       echo "Could not move file"
       return 1
    fi

    #check the renamed file content-type
    if [ -f "/etc/mime.types" ]
    then
      check_content_type "$1/${ALT_TEST_TEXT_FILE}" "text/plain"
    fi

    # Check the contents of the alt file
    local ALT_FILE_LENGTH; ALT_FILE_LENGTH=$(wc -c < "${ALT_TEST_TEXT_FILE}")
    if [ "$ALT_FILE_LENGTH" -ne "$ALT_TEXT_LENGTH" ]
    then
       echo "moved file length is not as expected expected: $ALT_TEXT_LENGTH  got: $ALT_FILE_LENGTH"
       return 1
    fi

    # Verify full content, not just length (guards against issue #1944, where
    # renames produced a correctly-sized but zero-filled file).
    local ALT_FILE_CONTENT; ALT_FILE_CONTENT=$(cat "${ALT_TEST_TEXT_FILE}")
    if [ "${ALT_FILE_CONTENT}" != "${TEST_TEXT}" ]
    then
       echo "moved file content does not match expected: '${TEST_TEXT}' got: '${ALT_FILE_CONTENT}'"
       return 1
    fi

    # clean up
    rm_test_file "${ALT_TEST_TEXT_FILE}"
}

function test_mv_file_nocache_content {
    # Regression for https://github.com/s3fs-fuse/s3fs-fuse/issues/1944
    # Reproduces "Bad behaviour 2" from the original report: file exists,
    # local cache is dropped, then rename. Without the e4f85c1 fix in
    # FdEntity::Open the freshly-recreated pagelist would be marked
    # "modified" rather than "not loaded", and subsequent reads would
    # serve the zero-filled placeholder cache instead of fetching from S3.
    describe "Testing mv file after dropping local cache (issue #1944) ..."
    if ! s3fs_args | grep -q use_cache; then
        echo "skipping: this test requires use_cache"
        return 0
    fi

    local CACHE_TESTRUN_DIR=$1

    mk_test_file

    # Preflight 1: confirm s3fs has the source content. If async upload
    # (e.g. streamupload) has not yet reached S3, the rename below would
    # fail with 404 from the S3-side copy -- a distinguishable error
    # mode from the bug we're checking for, which is a successful rename
    # to an all-zeros file.
    local PREFLIGHT; PREFLIGHT=$(cat "${TEST_TEXT_FILE}")
    if [ "${PREFLIGHT}" != "${TEST_TEXT}" ]; then
        echo "preflight: source file is not readable as expected"
        return 1
    fi

    # Drop the local cache so rename has to recreate the FdEntity from
    # scratch. .mirror entries are inode-keyed hardlinks with random
    # names -- no path-based cleanup is possible there; removing the
    # cache file and stat file is what forces FdEntity::Open down the
    # path that #1944 used to corrupt.
    local CACHE_FILE="${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${TEST_TEXT_FILE}"
    local STAT_FILE="${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${TEST_TEXT_FILE}"

    # Preflight 2: cache really is where we expect.
    if [ ! -f "${CACHE_FILE}" ]; then
        echo "preflight: expected cache file not found at ${CACHE_FILE}"
        return 1
    fi
    rm -f "${CACHE_FILE}" "${STAT_FILE}"
    # Preflight 3: removal worked.
    if [ -f "${CACHE_FILE}" ]; then
        echo "preflight: cache file still present after removal"
        return 1
    fi

    mv "${TEST_TEXT_FILE}" "${ALT_TEST_TEXT_FILE}"

    local ALT_FILE_CONTENT; ALT_FILE_CONTENT=$(cat "${ALT_TEST_TEXT_FILE}")
    if [ "${ALT_FILE_CONTENT}" != "${TEST_TEXT}" ]
    then
       echo "renamed file content is wrong after cache drop: expected '${TEST_TEXT}' got '${ALT_FILE_CONTENT}'"
       return 1
    fi

    rm_test_file "${ALT_TEST_TEXT_FILE}"
}

function test_mv_to_exist_file {
    describe "Testing mv file to exist file function ..."

    local BIG_MV_FILE_BLOCK_SIZE=$((BIG_FILE_BLOCK_SIZE + 1))

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${BIG_FILE}"
    ../../junk_data $((BIG_MV_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${BIG_FILE}-mv"

    mv "${BIG_FILE}" "${BIG_FILE}-mv"

    rm_test_file "${BIG_FILE}-mv"
}

function test_rename_onto_open_file {
    describe "Testing rename onto an open file ..."

    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${ALT_TEST_TEXT_FILE}"

    # Renaming an open file onto another open file leaves two descriptors on
    # the same path.  s3fs must keep the fd entity of the replaced file for
    # the descriptor which still refers to it, instead of destroying it or
    # letting it answer for the path, and must never write it back over the
    # object which was renamed in.
    ../../rename_onto_open_file "${TEST_TEXT_FILE}" "${ALT_TEST_TEXT_FILE}"

    # [NOTE]
    # Check the object instead of the mount point: the test program has just
    # read the renamed in file, so a write back of the replaced file would be
    # hidden by the kernel page cache.  The renamed in file is 6 bytes long
    # and the file it replaced was 25 bytes long.
    #
    grep -qiE '^Content-Length: 6[[:space:]]*$' <<< "$(s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}")"

    # The replaced file must not be written anywhere else either: the
    # destination is the only object under its name, and no internal
    # temporary path of s3fs reaches the bucket.
    #
    local KEYS; KEYS=$(s3_list_keys "${TEST_BUCKET_1}" "${OBJECT_NAME}")
    if [ "${KEYS}" != "${OBJECT_NAME}" ]; then
        echo "unexpected objects under ${OBJECT_NAME}: ${KEYS}"
        return 1
    fi
    KEYS=$(s3_list_keys "${TEST_BUCKET_1}" " __S3FS_")
    if [ -n "${KEYS}" ]; then
        echo "unexpected objects with an s3fs temporary path: ${KEYS}"
        return 1
    fi

    rm_test_file "${ALT_TEST_TEXT_FILE}"
}

function test_mv_empty_directory {
    describe "Testing mv directory function ..."
    if [ -e "${TEST_DIR}" ]; then
       echo "Unexpected, this file/directory exists: ${TEST_DIR}"
       return 1
    fi

    mk_test_dir

    mv "${TEST_DIR}" "${TEST_DIR}_rename"
    if [ ! -d "${TEST_DIR}_rename" ]; then
       echo "Directory ${TEST_DIR} was not renamed"
       return 1
    fi

    rmdir "${TEST_DIR}_rename"
    if [ -e "${TEST_DIR}_rename" ]; then
       echo "Could not remove the test directory, it still exists: ${TEST_DIR}_rename"
       return 1
    fi
}

function test_mv_nonempty_directory {
    describe "Testing mv directory function ..."
    if [ -e "${TEST_DIR}" ]; then
       echo "Unexpected, this file/directory exists: ${TEST_DIR}"
       return 1
    fi

    mk_test_dir

    touch "${TEST_DIR}"/file

    mv "${TEST_DIR}" "${TEST_DIR}_rename"
    if [ ! -d "${TEST_DIR}_rename" ]; then
       echo "Directory ${TEST_DIR} was not renamed"
       return 1
    fi

    rm -r "${TEST_DIR}_rename"
    if [ -e "${TEST_DIR}_rename" ]; then
       echo "Could not remove the test directory, it still exists: ${TEST_DIR}_rename"
       return 1
    fi
}

function test_redirects {
    describe "Testing redirects ..."

    mk_test_file "ABCDEF"

    local CONTENT; CONTENT=$(cat "${TEST_TEXT_FILE}")

    if [ "${CONTENT}" != "ABCDEF" ]; then
       echo "CONTENT read is unexpected, got ${CONTENT}, expected ABCDEF"
       return 1
    fi

    echo "XYZ" > "${TEST_TEXT_FILE}"

    CONTENT=$(cat "${TEST_TEXT_FILE}")

    if [ "${CONTENT}" != "XYZ" ]; then
       echo "CONTENT read is unexpected, got ${CONTENT}, expected XYZ"
       return 1
    fi

    echo "123456" >> "${TEST_TEXT_FILE}"

    local LINE1; LINE1=$(sed -n '1,1p' "${TEST_TEXT_FILE}")
    local LINE2; LINE2=$(sed -n '2,2p' "${TEST_TEXT_FILE}")

    if [ "${LINE1}" != "XYZ" ]; then
       echo "LINE1 was not as expected, got ${LINE1}, expected XYZ"
       return 1
    fi

    if [ "${LINE2}" != "123456" ]; then
       echo "LINE2 was not as expected, got ${LINE2}, expected 123456"
       return 1
    fi

    # clean up
    rm_test_file
}

function test_mkdir_rmdir {
    describe "Testing creation/removal of a directory ..."

    if [ -e "${TEST_DIR}" ]; then
       echo "Unexpected, this file/directory exists: ${TEST_DIR}"
       return 1
    fi

    mk_test_dir
    rm_test_dir
}

function test_chmod {
    describe "Testing chmod file function ..."

    # create the test file again
    mk_test_file

    local ORIGINAL_PERMISSIONS; ORIGINAL_PERMISSIONS=$(get_permissions "${TEST_TEXT_FILE}")

    chmod 777 "${TEST_TEXT_FILE}";

    # if they're the same, we have a problem.
    local CHANGED_PERMISSIONS; CHANGED_PERMISSIONS=$(get_permissions "${TEST_TEXT_FILE}")
    if [ "${CHANGED_PERMISSIONS}" = "${ORIGINAL_PERMISSIONS}" ]
    then
      echo "Could not modify ${TEST_TEXT_FILE} permissions"
      return 1
    fi

    # clean up
    rm_test_file
}

function test_chown {
    describe "Testing chown file function ..."

    # create the test file again
    mk_test_file

    local ORIGINAL_PERMISSIONS
    ORIGINAL_PERMISSIONS=$(get_user_and_group "${TEST_TEXT_FILE}")

    # [NOTE]
    # Prevents test interruptions due to permission errors, etc.
    # If the chown command fails, an error will occur with the
    # following judgment statement. So skip the chown command error.
    # '|| true' was added due to a problem with Travis CI and MacOS
    # and ensure_diskfree option.
    #
    chown 1000:1000 "${TEST_TEXT_FILE}" || true

    # if they're the same, we have a problem.
    local CHANGED_PERMISSIONS
    CHANGED_PERMISSIONS=$(get_user_and_group "${TEST_TEXT_FILE}")
    if [ "${CHANGED_PERMISSIONS}" = "${ORIGINAL_PERMISSIONS}" ]
    then
      if [ "${ORIGINAL_PERMISSIONS}" = "1000:1000" ]
      then
        echo "Could not be strict check because original file permission 1000:1000"
      else
        echo "Could not modify ${TEST_TEXT_FILE} ownership($ORIGINAL_PERMISSIONS to 1000:1000)"
        return 1
      fi
    fi

    # clean up
    rm_test_file
}

function test_list {
    describe "Testing list ..."
    mk_test_file
    mk_test_dir

    local file_list=(*)
    local file_cnt=${#file_list[@]}
    if [ "${file_cnt}" -ne 2 ]; then
        echo "Expected 2 file but got ${file_cnt}"
        echo "Files: " "${file_list[@]}"
        return 1
    fi

    rm_test_file
    rm_test_dir
}

function test_remove_nonempty_directory {
    describe "Testing removing a non-empty directory ..."
    mk_test_dir
    touch "${TEST_DIR}/file"
    grep -q "Directory not empty" <<< "$(rmdir "${TEST_DIR}" 2>&1)"
    rm "${TEST_DIR}/file"
    rm_test_dir
}

function test_list_directory_after_failed_rmdir {
    describe "Test listing a non-empty directory after a failed rmdir ..."

    # [NOTE]
    # The objects are created with s3_cp(not through the mount
    # point) like a directory written by another client, so that the
    # children are not in the stat cache.  s3fs_readdir merges stat
    # cache entries into its result, which would hide an incomplete
    # listing cache entry.
    #
    local DIR_NAME; DIR_NAME="dir_$(basename "${PWD}")_failed_rmdir"
    local OBJECT_PREFIX; OBJECT_PREFIX=$(basename "${PWD}")/"${DIR_NAME}"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/" --header "Content-Type: application/x-directory" < /dev/null
    echo data1 | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/file1"
    echo data2 | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/file2"
    echo data3 | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/file3"

    # rmdir must fail, and must not poison the listing cache with the
    # truncated(max-keys=2) listing requested for the emptiness check.
    grep -q "Directory not empty" <<< "$(rmdir "${DIR_NAME}" 2>&1)"

    local FILE_CNT; FILE_CNT=$(find "${DIR_NAME}" -mindepth 1 -maxdepth 1 | wc -l)
    if [ "${FILE_CNT}" -ne 3 ]; then
        echo "Expected 3 files in ${DIR_NAME} but got ${FILE_CNT}"
        return 1
    fi

    rm -r "${DIR_NAME}"
}

function test_rename_directory_after_list {
    describe "Test renaming a directory with a subdirectory after listing it ..."

    # [NOTE]
    # The objects are created with s3_cp like in
    # test_list_directory_after_failed_rmdir.
    #
    local DIR_NAME; DIR_NAME="dir_$(basename "${PWD}")_rename_after_list"
    local TO_DIR_NAME; TO_DIR_NAME="${DIR_NAME}_renamed"
    local OBJECT_PREFIX; OBJECT_PREFIX=$(basename "${PWD}")/"${DIR_NAME}"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/" --header "Content-Type: application/x-directory" < /dev/null
    echo direct | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/file1"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/subdir/" --header "Content-Type: application/x-directory" < /dev/null
    echo nested | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/subdir/file2"

    # Listing the directory stores the one-level list in the listing
    # cache; the rename must not consume it as the recursive object
    # list, otherwise objects under the subdirectory are left behind.
    ls "${DIR_NAME}" > /dev/null

    mv "${DIR_NAME}" "${TO_DIR_NAME}"

    cmp "${TO_DIR_NAME}/file1" <(echo direct)
    cmp "${TO_DIR_NAME}/subdir/file2" <(echo nested)
    if [ -e "${DIR_NAME}" ]; then
        echo "${DIR_NAME} still exists after mv"
        return 1
    fi

    rm -r "${TO_DIR_NAME}"
}

function test_rename_directory_without_subdir_object {
    describe "Test renaming a directory whose subdirectory has no object ..."

    # [NOTE]
    # The objects are created with s3_cp like in
    # test_rename_directory_after_list.  No object is created for the
    # middle directory, so it exists only as a common prefix and the
    # rename has to descend into a directory which the bucket does not
    # name.  Listing the tree first stores a one-level list for every
    # level in the listing cache, which the rename then consumes.
    #
    local DIR_NAME; DIR_NAME="dir_$(basename "${PWD}")_rename_no_subdir_object"
    local TO_DIR_NAME; TO_DIR_NAME="${DIR_NAME}_renamed"
    local OBJECT_PREFIX; OBJECT_PREFIX=$(basename "${PWD}")/"${DIR_NAME}"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/" --header "Content-Type: application/x-directory" < /dev/null
    echo direct | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/file1"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/mid/deep/" --header "Content-Type: application/x-directory" < /dev/null
    echo nested | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/mid/deep/file2"

    ls -R "${DIR_NAME}" > /dev/null

    mv "${DIR_NAME}" "${TO_DIR_NAME}"

    cmp "${TO_DIR_NAME}/file1" <(echo direct)
    cmp "${TO_DIR_NAME}/mid/deep/file2" <(echo nested)
    if [ -e "${DIR_NAME}" ]; then
        echo "${DIR_NAME} still exists after mv"
        return 1
    fi

    # [NOTE]
    # Check the objects as well as the mount point.  An object left
    # behind under the old prefix is not necessarily visible there,
    # because the rename removes the objects of the directories above it.
    #
    if s3_head "${TEST_BUCKET_1}/${OBJECT_PREFIX}/file1"; then
        echo "${OBJECT_PREFIX}/file1 was left behind"
        return 1
    fi
    if s3_head "${TEST_BUCKET_1}/${OBJECT_PREFIX}/mid/deep/file2"; then
        echo "${OBJECT_PREFIX}/mid/deep/file2 was left behind"
        return 1
    fi

    rm -r "${TO_DIR_NAME}"
}

function test_external_directory_creation {
    describe "Test external directory creation ..."
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/directory/"${TEST_TEXT_FILE}"
    echo "data" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"
    grep -q directory <<< "$(ls)"
    stat directory >/dev/null 2>&1
    grep -q 750$ <<< "$(get_permissions directory)"
    ls directory
    cmp <(echo "data") directory/"${TEST_TEXT_FILE}"
    rm -f directory/"${TEST_TEXT_FILE}"
}

function test_external_no_slash_directory_object {
    describe "Test old style directory object without trailing slash ..."
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/no_slash_dir
    s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "Content-Type: application/x-directory" < /dev/null
    [ -d no_slash_dir ]
    # updating metadata replaces the old style "dir" object with "dir/"
    chmod 700 no_slash_dir
    grep -q 700$ <<< "$(get_permissions no_slash_dir)"
    touch no_slash_dir/"${TEST_TEXT_FILE}"
    rm no_slash_dir/"${TEST_TEXT_FILE}"
    rmdir no_slash_dir
    if s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}"; then
        return 1
    fi
    if s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}/"; then
        return 1
    fi
}

function test_chmod_listed_directory_keeps_metadata {
    describe "Test chmod after listing copies the directory object ..."

    # [NOTE]
    # With nocopyapi the directory object is always recreated instead of
    # copied, so metadata from other clients cannot be preserved.
    #
    if grep -q nocopyapi <<< "$(s3fs_args)"; then
        echo "This test does not run with nocopyapi"
        return 0
    fi

    # [NOTE]
    # FUSE-T hands s3fs permission-only modes in chmod (the S_IFDIR/S_IFREG
    # type bits are stripped), so the copied directory object carries
    # x-amz-meta-mode 488 rather than 16872 and the assertion below cannot
    # match.
    # https://github.com/macos-fuse-t/fuse-t/issues/133
    # fuse-t is also run with "noattrcache", so the kernel
    # issues a getattr before the chmod that reloads the directory type
    # directly from a HEAD, healing the stat cache regardless of what the
    # listing stored.  The test therefore cannot probe the poisoned-type
    # path on macos.
    #
    if [ "$(uname)" = "Darwin" ]; then
        echo "This test does not run on macos"
        return 0
    fi

    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_DIR}"/

    # Create a "dir/" object externally, carrying metadata from another client.
    # x-amz-meta-mode 16877 is 0755 with S_IFDIR.
    s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" \
        --header "Content-Type: application/x-directory" \
        --header "x-amz-meta-mode: 16877" \
        --header "x-amz-meta-foreign: keepme" < /dev/null

    local HEADERS; HEADERS=$(s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}")
    if ! has_header "${HEADERS}" "x-amz-meta-foreign: keepme"; then
        echo "The object does not have the x-amz-meta-foreign header after upload"
        return 1
    fi

    # List the parent so that readdir fills the stat cache from the listing.
    if ! grep -q "${TEST_DIR}" <<< "$(ls)"; then
        echo "Not found ${TEST_DIR} directory"
        return 1
    fi

    # A metadata update on a directory backed by a "dir/" object must copy
    # the object in place, which keeps metadata set by other clients and
    # adds no metadata of its own except the changed values.  If the
    # listing poisoned the cached directory type, s3fs instead deletes the
    # "dir" key and recreates "dir/" from a full fresh header set.
    if ! chmod 750 "${TEST_DIR}"; then
        echo "Failed to set 750 permission for ${TEST_DIR} directory"
        return 1
    fi
    if ! grep -q 750$ <<< "$(get_permissions "${TEST_DIR}")"; then
        echo "Could not get the permission for ${TEST_DIR} directory"
        return 1
    fi

    HEADERS=$(s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}")
    # metadata from the other client survives
    if ! has_header "${HEADERS}" "x-amz-meta-foreign: keepme"; then
        echo "The object does not have the x-amz-meta-foreign header after permission change"
        return 1
    fi
    # 16872 is 0750 with S_IFDIR
    if ! has_header "${HEADERS}" "x-amz-meta-mode: 16872"; then
        echo "The object does not have the \"x-amz-meta-mode: 16872\" header after permission change"
        return 1
    fi
    # recreating the directory object stamps time metadata that chmod on a
    # copied object never adds
    if has_header "${HEADERS}" "x-amz-meta-mtime"; then
        echo "chmod recreated the ${OBJECT_NAME} object instead of copying it" 1>&2
        return 1
    fi

    rm_test_dir
}

#
# Without compat_dir, "_$folder$" is a part of a name.  The three tests below
# check that a name "X_$folder$Y" is never taken for the directory "X".
#
# [NOTE]
# With compat_dir, "X_$folder$Y" is looked up as "X", so the first two
# tests cannot create such a name beside "X" and do not run.
#
function test_chmod_directory_with_folder_suffix_in_name {
    describe "Test chmod of a directory with _\$folder\$ in its name ..."

    if grep -q compat_dir <<< "$(s3fs_args)"; then
        echo "This test does not run with compat_dir"
        return 0
    fi

    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_DIR}"/
    local SUFFIX_DIR="${TEST_DIR}_\$folder\$x"

    mk_test_dir
    chmod 700 "${TEST_DIR}"
    local ORIGINAL_MODE; ORIGINAL_MODE=$(s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}" | grep -i "^x-amz-meta-mode" | tr -d '\r')

    mkdir "${SUFFIX_DIR}"

    # List the parent so that readdir fills the stat cache from the listing.
    ls > /dev/null

    # The update must go to the object of this directory, not to "dir/".
    chmod 777 "${SUFFIX_DIR}"

    local CHANGED_MODE; CHANGED_MODE=$(s3_head "${TEST_BUCKET_1}/${OBJECT_NAME}" | grep -i "^x-amz-meta-mode" | tr -d '\r')
    if [ "${CHANGED_MODE}" != "${ORIGINAL_MODE}" ]; then
        echo "chmod of ${SUFFIX_DIR} changed the ${OBJECT_NAME} object(${ORIGINAL_MODE} to ${CHANGED_MODE})"
        return 1
    fi
    if ! grep -q 777$ <<< "$(get_permissions "${SUFFIX_DIR}")"; then
        echo "Could not modify ${SUFFIX_DIR} permissions"
        return 1
    fi

    rm_test_dir
    rmdir "${SUFFIX_DIR}"
}

function test_stat_file_with_folder_suffix_in_name {
    describe "Test that a file with _\$folder\$ in its name does not change the attributes of another file ..."

    if grep -q compat_dir <<< "$(s3fs_args)"; then
        echo "This test does not run with compat_dir"
        return 0
    fi

    local SUFFIX_FILE="${TEST_TEXT_FILE}_\$folder\$x"

    echo "data" > "${TEST_TEXT_FILE}"
    chmod 600 "${TEST_TEXT_FILE}"
    echo "other longer data" > "${SUFFIX_FILE}"
    chmod 644 "${SUFFIX_FILE}"

    # Let the kernel and s3fs forget the attributes of both files, so that
    # the lookups below reach s3fs and the object store.
    sleep 2
    cat "${SUFFIX_FILE}" > /dev/null

    if ! grep -q 600$ <<< "$(get_permissions "${TEST_TEXT_FILE}")"; then
        echo "${TEST_TEXT_FILE} has the permissions of ${SUFFIX_FILE}: $(get_permissions "${TEST_TEXT_FILE}")"
        return 1
    fi
    if [ "$(get_size "${TEST_TEXT_FILE}")" -ne 5 ]; then
        echo "${TEST_TEXT_FILE} has the size of ${SUFFIX_FILE}: $(get_size "${TEST_TEXT_FILE}")"
        return 1
    fi

    rm_test_file
    rm_test_file "${SUFFIX_FILE}"
}

function test_append_after_missing_folder_suffix_lookup {
    describe "Test that a failed lookup of a name with _\$folder\$ does not hide another file ..."

    echo "entry 1" > "${TEST_TEXT_FILE}"

    # Let the kernel and s3fs forget the attributes of the file, so that the
    # append below makes the kernel look it up again.
    sleep 2

    # [NOTE]
    # Without compat_dir the lookup fails.  With compat_dir it may find the
    # file itself, as it looks up "X_$folder$" as "X".
    #
    stat "${TEST_TEXT_FILE}_\$folder\$" > /dev/null 2>&1 || true

    # The append must not find the file missing, or it would replace it.
    echo "entry 2" >> "${TEST_TEXT_FILE}"
    if [ "$(cat "${TEST_TEXT_FILE}")" != "$(printf 'entry 1\nentry 2')" ]; then
        echo "The append replaced the content of ${TEST_TEXT_FILE}: $(cat "${TEST_TEXT_FILE}")"
        return 1
    fi

    rm_test_file
}

function test_external_modification {
    describe "Test external modification to an object ..."
    echo "old" > "${TEST_TEXT_FILE}"

    # [NOTE]
    # If the stat and file cache directory are enabled, an error will
    # occur if the unixtime(sec) value does not change.
    # If mtime(ctime/atime) when updating from the external program
    # (awscli) is the same unixtime value as immediately before, the
    # cache will be read out.
    # Therefore, we need to wait over 1 second here.
    #
    # On MacOS, the NFS client can keep the old file size in its
    # attribute cache, which the "noattrcache" option does not disable,
    # and then reads only that many bytes even though s3fs fetched the
    # new object.  Waiting an additional 1 sec usually, but not always,
    # avoids this.
    # https://github.com/macos-fuse-t/fuse-t/issues/134
    #
    sleep 1
    wait_ostype 1 "Darwin"

    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo "new new" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"

    cmp "${TEST_TEXT_FILE}" <(echo "new new")
    rm -f "${TEST_TEXT_FILE}"
}

function test_external_creation {
    describe "Test external creation of an object ..."
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"

    # [NOTE]
    # If noobj_cache is enabled, register that cache here.
    #
    [ ! -e "${TEST_TEXT_FILE}" ]

    # [NOTE]
    # If noobj_cache is enabled, we cannot be sure that it is registered in that cache.
    # That's because an error will occur if the upload by aws cli takes more than 1 second.
    #
    echo "data" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"

    wait_ostype 1

    [ -e "${TEST_TEXT_FILE}" ]

    rm -f "${TEST_TEXT_FILE}"
}

function test_read_external_object() {
    describe "create objects via aws CLI and read via s3fs ..."
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo "test" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"
    cmp "${TEST_TEXT_FILE}" <(echo "test")
    rm -f "${TEST_TEXT_FILE}"
}

function test_read_external_dir_object() {
    describe "create directory objects via aws CLI and read via s3fs ..."
    local SUB_DIR_NAME;      SUB_DIR_NAME="subdir"
    local SUB_DIR_TEST_FILE; SUB_DIR_TEST_FILE="${SUB_DIR_NAME}/${TEST_TEXT_FILE}"
    local OBJECT_NAME;       OBJECT_NAME=$(basename "${PWD}")/"${SUB_DIR_TEST_FILE}"

    echo "test" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"

    if grep -q '1969-12-31[[:space:]]23:59:59[.]000000000' <<< "$(stat "${SUB_DIR_NAME}")"; then
        echo "sub directory a/c/m time is underflow(-1)."
        return 1
    fi
    rm -rf "${SUB_DIR_NAME}"
}

function test_update_metadata_external_small_object() {
    describe "update meta to small file after created file by aws cli"

    # [NOTE]
    # Use the only filename in the test to avoid being affected by noobjcache.
    #
    local TEST_FILE_EXT; TEST_FILE_EXT=$(mktemp "XXXXXXXXXX")
    local TEST_CHMOD_FILE="${TEST_TEXT_FILE}_chmod.${TEST_FILE_EXT}"
    local TEST_CHOWN_FILE="${TEST_TEXT_FILE}_chown.${TEST_FILE_EXT}"
    local TEST_UTIMENS_FILE="${TEST_TEXT_FILE}_utimens.${TEST_FILE_EXT}"
    local TEST_SETXATTR_FILE="${TEST_TEXT_FILE}_set_xattr.${TEST_FILE_EXT}"
    local TEST_RMXATTR_FILE="${TEST_TEXT_FILE}_rm_xattr.${TEST_FILE_EXT}"

    local TEST_INPUT="TEST_STRING_IN_SMALL_FILE"

    #
    # chmod
    #
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_CHMOD_FILE}"
    echo "${TEST_INPUT}" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"
    chmod +x "${TEST_CHMOD_FILE}"
    cmp "${TEST_CHMOD_FILE}" <(echo "${TEST_INPUT}")

    #
    # chown
    #
    OBJECT_NAME=$(basename "${PWD}")/"${TEST_CHOWN_FILE}"
    echo "${TEST_INPUT}" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"
    chown "${UID}" "${TEST_CHOWN_FILE}"
    cmp "${TEST_CHOWN_FILE}" <(echo "${TEST_INPUT}")

    #
    # utimens
    #
    OBJECT_NAME=$(basename "${PWD}")/"${TEST_UTIMENS_FILE}"
    echo "${TEST_INPUT}" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"
    touch "${TEST_UTIMENS_FILE}"
    cmp "${TEST_UTIMENS_FILE}" <(echo "${TEST_INPUT}")

    #
    # set xattr
    #
    OBJECT_NAME=$(basename "${PWD}")/"${TEST_SETXATTR_FILE}"
    echo "${TEST_INPUT}" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}"
    set_xattr key value "${TEST_SETXATTR_FILE}"
    cmp "${TEST_SETXATTR_FILE}" <(echo "${TEST_INPUT}")
    XATTR_VALUE=$(get_xattr key "${TEST_SETXATTR_FILE}")
    if [ -z "${XATTR_VALUE}" ] || [ "${XATTR_VALUE}" != "value" ]; then
        echo "could not read xattr(key) value."
        return 1
    fi

    #
    # remove xattr
    #
    # "%7B%22key%22%3A%22dmFsdWU%3D%22%7D" = {"key":"value"}
    #
    # [FIXME]
    # FUSE-T does not pass extended attributes to the file system.  macOS
    # keeps them in AppleDouble "._" files instead, so the xattr stored in
    # the object metadata is not visible on macos.
    # https://github.com/macos-fuse-t/fuse-t/issues/74
    #
    if ! grep -q Darwin <<< "$(uname)"; then
        OBJECT_NAME=$(basename "${PWD}")/"${TEST_RMXATTR_FILE}"
        echo "${TEST_INPUT}" | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-xattr: %7B%22key%22%3A%22dmFsdWU%3D%22%7D"
        del_xattr key "${TEST_RMXATTR_FILE}"
        cmp "${TEST_RMXATTR_FILE}" <(echo "${TEST_INPUT}")
        if find_xattr key "${TEST_RMXATTR_FILE}"; then
            echo "could read xattr(key) value after removing it."
            return 1
        fi
    fi

    rm -f "${TEST_CHMOD_FILE}"
    rm -f "${TEST_CHOWN_FILE}"
    rm -f "${TEST_UTIMENS_FILE}"
    rm -f "${TEST_SETXATTR_FILE}"
    rm -f "${TEST_RMXATTR_FILE}"
}

function test_update_metadata_external_large_object() {
    describe "update meta to large file after created file by aws cli"

    # [NOTE]
    # Use the only filename in the test to avoid being affected by noobjcache.
    #
    local TEST_FILE_EXT; TEST_FILE_EXT=$(mktemp "XXXXXXXXXX")
    local TEST_CHMOD_FILE="${TEST_TEXT_FILE}_chmod.${TEST_FILE_EXT}"
    local TEST_CHOWN_FILE="${TEST_TEXT_FILE}_chown.${TEST_FILE_EXT}"
    local TEST_UTIMENS_FILE="${TEST_TEXT_FILE}_utimens.${TEST_FILE_EXT}"
    local TEST_SETXATTR_FILE="${TEST_TEXT_FILE}_set_xattr.${TEST_FILE_EXT}"
    local TEST_RMXATTR_FILE="${TEST_TEXT_FILE}_rm_xattr.${TEST_FILE_EXT}"

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEMP_DIR}/${BIG_FILE}"

    #
    # chmod
    #
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_CHMOD_FILE}"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" < "${TEMP_DIR}/${BIG_FILE}"
    chmod +x "${TEST_CHMOD_FILE}"
    cmp "${TEST_CHMOD_FILE}" "${TEMP_DIR}/${BIG_FILE}"

    #
    # chown
    #
    OBJECT_NAME=$(basename "${PWD}")/"${TEST_CHOWN_FILE}"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" < "${TEMP_DIR}/${BIG_FILE}"
    chown "${UID}" "${TEST_CHOWN_FILE}"
    cmp "${TEST_CHOWN_FILE}" "${TEMP_DIR}/${BIG_FILE}"

    #
    # utimens
    #
    OBJECT_NAME=$(basename "${PWD}")/"${TEST_UTIMENS_FILE}"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" < "${TEMP_DIR}/${BIG_FILE}"
    touch "${TEST_UTIMENS_FILE}"
    cmp "${TEST_UTIMENS_FILE}" "${TEMP_DIR}/${BIG_FILE}"

    #
    # set xattr
    #
    OBJECT_NAME=$(basename "${PWD}")/"${TEST_SETXATTR_FILE}"
    s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" < "${TEMP_DIR}/${BIG_FILE}"
    set_xattr key value "${TEST_SETXATTR_FILE}"
    cmp "${TEST_SETXATTR_FILE}" "${TEMP_DIR}/${BIG_FILE}"
    XATTR_VALUE=$(get_xattr key "${TEST_SETXATTR_FILE}")
    if [ -z "${XATTR_VALUE}" ] || [ "${XATTR_VALUE}" != "value" ]; then
        echo "could not read xattr(key) value."
        return 1
    fi

    #
    # remove xattr
    #
    # "%7B%22key%22%3A%22dmFsdWU%3D%22%7D" = {"key":"value"}
    #
    # [FIXME]
    # FUSE-T does not pass extended attributes to the file system.  macOS
    # keeps them in AppleDouble "._" files instead, so the xattr stored in
    # the object metadata is not visible on macos.
    # https://github.com/macos-fuse-t/fuse-t/issues/74
    #
    if ! grep -q Darwin <<< "$(uname)"; then
        OBJECT_NAME=$(basename "${PWD}")/"${TEST_RMXATTR_FILE}"
        s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-xattr: %7B%22key%22%3A%22dmFsdWU%3D%22%7D" < "${TEMP_DIR}/${BIG_FILE}"
        del_xattr key "${TEST_RMXATTR_FILE}"
        cmp "${TEST_RMXATTR_FILE}" "${TEMP_DIR}/${BIG_FILE}"
        if find_xattr key "${TEST_RMXATTR_FILE}"; then
            echo "could read xattr(key) value after removing it."
            return 1
        fi
    fi

    rm -f "${TEMP_DIR}/${BIG_FILE}"
    rm -f "${TEST_CHMOD_FILE}"
    rm -f "${TEST_CHOWN_FILE}"
    rm -f "${TEST_UTIMENS_FILE}"
    rm -f "${TEST_SETXATTR_FILE}"
    rm -f "${TEST_RMXATTR_FILE}"
}

function test_rename_before_close {
    describe "Testing rename before close ..."

    # shellcheck disable=SC2094
    (
        echo foo
        mv "${TEST_TEXT_FILE}" "${TEST_TEXT_FILE}.new"
    ) > "${TEST_TEXT_FILE}"

    if ! cmp <(echo "foo") "${TEST_TEXT_FILE}.new"; then
        echo "rename before close failed"
        return 1
    fi

    rm_test_file "${TEST_TEXT_FILE}.new"
    rm -f "${TEST_TEXT_FILE}"
}

function test_multipart_upload {
    describe "Testing multi-part upload ..."

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEMP_DIR}/${BIG_FILE}"
    dd if="${TEMP_DIR}/${BIG_FILE}" of="${BIG_FILE}" bs="${BIG_FILE_BLOCK_SIZE}" count="${BIG_FILE_COUNT}"

    # Verify contents of file
    echo "Comparing test file"
    if ! cmp "${TEMP_DIR}/${BIG_FILE}" "${BIG_FILE}"
    then
       return 1
    fi

    rm -f "${TEMP_DIR}/${BIG_FILE}"
    rm_test_file "${BIG_FILE}"
}

function test_multipart_copy {
    describe "Testing multi-part copy ..."

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEMP_DIR}/${BIG_FILE}"
    dd if="${TEMP_DIR}/${BIG_FILE}" of="${BIG_FILE}" bs="${BIG_FILE_BLOCK_SIZE}" count="${BIG_FILE_COUNT}"
    mv "${BIG_FILE}" "${BIG_FILE}-copy"

    # Verify contents of file
    echo "Comparing test file"
    if ! cmp "${TEMP_DIR}/${BIG_FILE}" "${BIG_FILE}-copy"
    then
       return 1
    fi

    #check the renamed file content-type
    check_content_type "$1/${BIG_FILE}-copy" "application/octet-stream"

    rm -f "${TEMP_DIR}/${BIG_FILE}"
    rm_test_file "${BIG_FILE}-copy"
}

function test_multipart_copy_chmod {
    describe "Testing chmod with multi-part copy ..."

    # BIG_FILE_LENGTH(25MB) >= multipart_threshold(25MB), so updating the
    # metadata goes through put_headers() -> multipart_put_head_request(),
    # and with multipart_copy_size=10 the server-side copy uses 3 parts.
    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEMP_DIR}/${BIG_FILE}"
    dd if="${TEMP_DIR}/${BIG_FILE}" of="${BIG_FILE}" bs="${BIG_FILE_BLOCK_SIZE}" count="${BIG_FILE_COUNT}"

    chmod 613 "${BIG_FILE}"

    local permissions; permissions=$(get_permissions "${BIG_FILE}")
    if [ "${permissions}" != "613" ]; then
        echo "chmod expected 613, got ${permissions}"
        return 1
    fi

    # Verify the copy did not corrupt the contents
    if ! cmp "${TEMP_DIR}/${BIG_FILE}" "${BIG_FILE}"; then
        return 1
    fi

    rm -f "${TEMP_DIR}/${BIG_FILE}"
    rm_test_file "${BIG_FILE}"
}

function test_multipart_mix {
    describe "Testing multi-part mix ..."

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEMP_DIR}/${BIG_FILE}"
    dd if="${TEMP_DIR}/${BIG_FILE}" of="${BIG_FILE}" bs="${BIG_FILE_BLOCK_SIZE}" count="${BIG_FILE_COUNT}"

    # (1) Edit the middle of an existing file
    #     modify directly(seek 7.5MB offset)
    #     In the case of nomultipart and nocopyapi,
    #     it makes no sense, but copying files is because it leaves no cache.
    #
    cp "${TEMP_DIR}/${BIG_FILE}" "${TEMP_DIR}/${BIG_FILE}-mix"
    cp "${BIG_FILE}" "${BIG_FILE}-mix"

    local MODIFY_START_BLOCK=$((15*1024*1024/2/4))
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}-mix" bs=4 count=4 seek="${MODIFY_START_BLOCK}" conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${TEMP_DIR}/${BIG_FILE}-mix" bs=4 count=4 seek="${MODIFY_START_BLOCK}" conv=notrunc

    # Verify contents of file
    echo "Comparing test file (1)"
    if ! cmp "${TEMP_DIR}/${BIG_FILE}-mix" "${BIG_FILE}-mix"
    then
       return 1
    fi

    # (2) Write to an area larger than the size of the existing file
    #     modify directly(over file end offset)
    #
    cp "${TEMP_DIR}/${BIG_FILE}" "${TEMP_DIR}/${BIG_FILE}-mix"
    cp "${BIG_FILE}" "${BIG_FILE}-mix"

    local OVER_FILE_BLOCK_POS=$((26*1024*1024/4))
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}-mix" bs=4 count=4 seek="${OVER_FILE_BLOCK_POS}" conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${TEMP_DIR}/${BIG_FILE}-mix" bs=4 count=4 seek="${OVER_FILE_BLOCK_POS}" conv=notrunc

    # Verify contents of file
    echo "Comparing test file (2)"
    if ! cmp "${TEMP_DIR}/${BIG_FILE}-mix" "${BIG_FILE}-mix"
    then
       return 1
    fi

    # (3) Writing from the 0th byte
    #
    cp "${TEMP_DIR}/${BIG_FILE}" "${TEMP_DIR}/${BIG_FILE}-mix"
    cp "${BIG_FILE}" "${BIG_FILE}-mix"

    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}-mix" bs=4 count=4 seek=0 conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${TEMP_DIR}/${BIG_FILE}-mix" bs=4 count=4 seek=0 conv=notrunc

    # Verify contents of file
    echo "Comparing test file (3)"
    if ! cmp "${TEMP_DIR}/${BIG_FILE}-mix" "${BIG_FILE}-mix"
    then
       return 1
    fi

    # (4) Write to the area within 5MB from the top
    #     modify directly(seek 1MB offset)
    #
    cp "${TEMP_DIR}/${BIG_FILE}" "${TEMP_DIR}/${BIG_FILE}-mix"
    cp "${BIG_FILE}" "${BIG_FILE}-mix"

    local MODIFY_START_BLOCK=$((1*1024*1024))
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}-mix" bs=4 count=4 seek="${MODIFY_START_BLOCK}" conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${TEMP_DIR}/${BIG_FILE}-mix" bs=4 count=4 seek="${MODIFY_START_BLOCK}" conv=notrunc

    # Verify contents of file
    echo "Comparing test file (4)"
    if ! cmp "${TEMP_DIR}/${BIG_FILE}-mix" "${BIG_FILE}-mix"
    then
       return 1
    fi

    # [NOTE]
    # For macos, in order to free up disk space for statvfs (or df command),
    # it is necessary to zero out the file size, delete it, and sync it.
    # In the case of macos, even if you delete a file, there seems to be a
    # delay in the free space being reflected.
    # Testing the ensure_diskfree option shows that if this is not done, free
    # disk space will be exhausted.
    #
    if [ "$(uname)" = "Darwin" ]; then
        cat /dev/null > "${TEMP_DIR}/${BIG_FILE}"
        cat /dev/null > "${TEMP_DIR}/${BIG_FILE}-mix"
        cat /dev/null > "${BIG_FILE}"
        cat /dev/null > "${BIG_FILE}-mix"
    fi

    rm -f "${TEMP_DIR}/${BIG_FILE}"
    rm -f "${TEMP_DIR}/${BIG_FILE}-mix"
    rm_test_file "${BIG_FILE}"
    rm_test_file "${BIG_FILE}-mix"

    if [ "$(uname)" = "Darwin" ]; then
        sync
    fi
}

function test_max_dirty_data_flush {
    describe "Testing mid-write flush by max_dirty_data ..."

    local MAX_DIRTY_DATA_FILE="max-dirty-data-test.bin"

    # Writing 64MB crosses max_dirty_data=50, forcing a flush while the file
    # is still open for writing; the final flush at close then combines
    # copying the already-uploaded head with uploading the modified tail.
    ../../junk_data $((64 * 1024 * 1024)) > "${TEMP_DIR}/${MAX_DIRTY_DATA_FILE}"
    cp "${TEMP_DIR}/${MAX_DIRTY_DATA_FILE}" "${MAX_DIRTY_DATA_FILE}"

    if ! cmp "${TEMP_DIR}/${MAX_DIRTY_DATA_FILE}" "${MAX_DIRTY_DATA_FILE}"; then
        return 1
    fi

    rm -f "${TEMP_DIR}/${MAX_DIRTY_DATA_FILE}"
    rm_test_file "${MAX_DIRTY_DATA_FILE}"
}

function test_utimens_during_multipart {
    describe "Testing utimens calling during multipart copy ..."

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEMP_DIR}/${BIG_FILE}"

    cp "${TEMP_DIR}/${BIG_FILE}" "${BIG_FILE}"

    # The second copy of the "-p" option calls utimens during multipart upload.
    cp -p "${TEMP_DIR}/${BIG_FILE}" "${BIG_FILE}"

    rm -f "${TEMP_DIR}/${BIG_FILE}"
    rm_test_file "${BIG_FILE}"
}

function test_special_characters {
    describe "Testing special characters ..."

    grep -q 'No such file or directory' <<< "$(ls 'special' 2>&1)"
    grep -q 'No such file or directory' <<< "$(ls 'special?' 2>&1)"
    grep -q 'No such file or directory' <<< "$(ls 'special*' 2>&1)"
    grep -q 'No such file or directory' <<< "$(ls 'special~' 2>&1)"
    grep -q 'No such file or directory' <<< "$(ls 'specialμ' 2>&1)"

    mkdir "TOYOTA TRUCK 8.2.2"
    rm -rf "TOYOTA TRUCK 8.2.2"
}

function test_hardlink {
    describe "Testing hardlinks ..."

    rm -f "${TEST_TEXT_FILE}"
    rm -f "${ALT_TEST_TEXT_FILE}"
    echo foo > "${TEST_TEXT_FILE}"

    # [NOTE]
    # FUSE-T reports the ENOTSUP from s3fs_link as 'Input/output error'.
    # https://github.com/macos-fuse-t/fuse-t/issues/132
    #
    grep -q -e 'Operation not supported' -e 'Not supported' -e 'Input/output error' <<< "$(ln "${TEST_TEXT_FILE}" "${ALT_TEST_TEXT_FILE}" 2>&1)"

    rm_test_file
    rm_test_file "${ALT_TEST_TEXT_FILE}"
}

function test_mknod {
    describe "Testing mknod system call function ..."

    local MKNOD_TEST_FILE_BASENAME="mknod_testfile"

    rm -f "${MKNOD_TEST_FILE_BASENAME}*"

    ../../mknod_test "${MKNOD_TEST_FILE_BASENAME}"
}

function test_symlink {
    describe "Testing symlinks ..."

    rm -f "${TEST_TEXT_FILE}"
    rm -f "${ALT_TEST_TEXT_FILE}"
    echo foo > "${TEST_TEXT_FILE}"

    ln -s "${TEST_TEXT_FILE}" "${ALT_TEST_TEXT_FILE}"
    cmp "${TEST_TEXT_FILE}" "${ALT_TEST_TEXT_FILE}"

    rm -f "${TEST_TEXT_FILE}"

    [ -L "${ALT_TEST_TEXT_FILE}" ]
    [ ! -f "${ALT_TEST_TEXT_FILE}" ]

    rm -f "${ALT_TEST_TEXT_FILE}"
}

function test_extended_attributes {
    describe "Testing extended attributes ..."

    rm -f "${TEST_TEXT_FILE}"
    touch "${TEST_TEXT_FILE}"

    # set value
    set_xattr key1 value0 "${TEST_TEXT_FILE}"
    grep -q '^value0$' <<< "$(get_xattr key1 "${TEST_TEXT_FILE}")"

    # over write value
    set_xattr key1 value1 "${TEST_TEXT_FILE}"
    grep -q '^value1$' <<< "$(get_xattr key1 "${TEST_TEXT_FILE}")"

    # append value
    set_xattr key2 value2 "${TEST_TEXT_FILE}"
    grep -q '^value1$' <<< "$(get_xattr key1 "${TEST_TEXT_FILE}")"
    grep -q '^value2$' <<< "$(get_xattr key2 "${TEST_TEXT_FILE}")"

    # remove value
    del_xattr key1 "${TEST_TEXT_FILE}"
    get_xattr key1 "${TEST_TEXT_FILE}" && return 1
    grep -q '^value2$' <<< "$(get_xattr key2 "${TEST_TEXT_FILE}")"

    # refuse names with '"' or ',', which would be stored as other attributes
    set_xattr 'key3":"dmFsdWUz","key4' value4 "${TEST_TEXT_FILE}" && return 1
    set_xattr 'key3,key4' value4 "${TEST_TEXT_FILE}" && return 1
    find_xattr key3 "${TEST_TEXT_FILE}" && return 1
    find_xattr key4 "${TEST_TEXT_FILE}" && return 1
    grep -q '^value2$' <<< "$(get_xattr key2 "${TEST_TEXT_FILE}")"

    rm_test_file
}

function test_mtime_file {
    describe "Testing mtime preservation function ..."

    # if the rename file exists, delete it
    if [ -e "${ALT_TEST_TEXT_FILE}" ] || [ -L "${ALT_TEST_TEXT_FILE}" ]
    then
       rm "${ALT_TEST_TEXT_FILE}"
    fi

    if [ -e "${ALT_TEST_TEXT_FILE}" ]
    then
       echo "Could not delete file ${ALT_TEST_TEXT_FILE}, it still exists"
       return 1
    fi

    # create the test file again
    mk_test_file

    #copy the test file with preserve mode
    cp -p "${TEST_TEXT_FILE}" "${ALT_TEST_TEXT_FILE}"

    local testmtime; testmtime=$(get_mtime "${TEST_TEXT_FILE}")
    local testctime; testctime=$(get_ctime "${TEST_TEXT_FILE}")
    local testatime; testatime=$(get_atime "${TEST_TEXT_FILE}")
    local altmtime;  altmtime=$(get_mtime "${ALT_TEST_TEXT_FILE}")
    local altctime;  altctime=$(get_ctime "${ALT_TEST_TEXT_FILE}")
    local altatime;  altatime=$(get_atime "${ALT_TEST_TEXT_FILE}")

    if [ "${testmtime}" != "${altmtime}" ] || [ "${testctime}" = "${altctime}" ] || [ "${testatime}" != "${altatime}" ]; then
       echo "cp(-p) expected times: mtime( ${testmtime} == ${altmtime} ), ctime( ${testctime} != ${altctime} ), atime( ${testatime} == ${altatime} )"
    fi

    rm_test_file
    rm_test_file "${ALT_TEST_TEXT_FILE}"
}

# [NOTE]
# If it mounted with relatime or noatime options , the "touch -a"
# command may not update the atime.
# In ubuntu:xenial, atime was updated even if relatime was granted.
# However, it was not updated in bionic/focal.
# We can probably update atime by explicitly specifying the strictatime
# option and running the "touch -a" command. However, the strictatime
# option cannot be set.
# Therefore, if the relatime option is set, the test with the "touch -a"
# command is bypassed.
# We do not know why atime is not updated may or not be affected by
# these options.(can't say for sure)
# However, if atime has not been updated, the s3fs_utimens entry point
# will not be called from FUSE library. We added this bypass because
# the test became unstable.
#
function test_update_time_chmod() {
    describe "Testing update time function chmod..."

    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    #
    # chmod -> update only ctime
    #
    chmod +x "${TEST_TEXT_FILE}"
    local atime; atime=$(get_atime "${TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TEST_TEXT_FILE}")
    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
       echo "chmod expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi
    rm_test_file
}

function test_update_time_chown() {
    describe "Testing update time function chown..."

    #
    # chown -> update only ctime
    #
    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    # [NOTE]
    # In this test, chown is called with the same UID.
    #
    chown "${UID}" "${TEST_TEXT_FILE}"

    local atime; atime=$(get_atime "${TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TEST_TEXT_FILE}")

    if ! grep -q Darwin <<< "$(uname)"; then
        if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
            echo "chown expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
            return 1
        fi
    else
        # [NOTE]
        # FUSE-T drops chown to a user or group that has a macOS account,
        # such as the current UID, so no time changes.
        # https://github.com/macos-fuse-t/fuse-t/issues/130
        #
        if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" != "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
            echo "chown expected same ctime: $base_ctime == $ctime, mtime: $base_mtime == $mtime and atime: $base_atime == $atime"
            return 1
        fi
    fi
    rm_test_file
}

function test_update_time_xattr() {
    describe "Testing update time function set_xattr..."

    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    #
    # set_xattr -> update only ctime
    #
    set_xattr key value "${TEST_TEXT_FILE}"
    local atime; atime=$(get_atime "${TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TEST_TEXT_FILE}")

    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
       echo "set_xattr expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi

    rm_test_file
}

function test_update_time_touch() {
    describe "Testing update time function touch..."

    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    #
    # touch -> update ctime/atime/mtime
    #
    touch "${TEST_TEXT_FILE}"
    local atime; atime=$(get_atime "${TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TEST_TEXT_FILE}")
    if [ "${base_atime}" = "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" = "${mtime}" ]; then
       echo "touch expected updated ctime: $base_ctime != $ctime, mtime: $base_mtime != $mtime, atime: $base_atime != $atime"
       return 1
    fi
    rm_test_file
}

function test_update_time_touch_t() {
    describe "Testing update time function touch -t..."

    local t0=1000000000  # 9 September 2001
    echo data > "${TEST_TEXT_FILE}"
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")

    #
    # touch -t -> set atime/mtime to the given time, update ctime to now
    #
    TZ=UTC touch -t 200109090146.40 "${TEST_TEXT_FILE}"
    local atime; atime=$(get_atime "${TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TEST_TEXT_FILE}")
    if [ "${atime%%.*}" != "${t0}" ] || [ "${mtime%%.*}" != "${t0}" ] || [ "${ctime%%.*}" -lt "${base_ctime%%.*}" ]; then
       echo "touch -t expected atime/mtime: ${t0} == $atime == $mtime and ctime not older than $base_ctime: $ctime"
       return 1
    fi
    rm_test_file
}

function test_update_time_touch_a() {
    describe "Testing update time function touch -a..."

    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    #
    # "touch -a" -> update ctime/atime, not update mtime
    #
    touch -a "${TEST_TEXT_FILE}"

    local atime; atime=$(get_atime "${TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TEST_TEXT_FILE}")

    if [ "${base_atime}" = "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
        echo "touch with -a option expected updated ctime: $base_ctime != $ctime, atime: $base_atime != $atime and same mtime: $base_mtime == $mtime"
        return 1
    fi
    rm_test_file
}

function test_update_time_append() {
    describe "Testing update time function append..."

    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    #
    # append -> update ctime/mtime, not update atime
    #
    echo foo >> "${TEST_TEXT_FILE}"
    local atime; atime=$(get_atime "${TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TEST_TEXT_FILE}")
    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" = "${mtime}" ]; then
        echo "append expected updated ctime: $base_ctime != $ctime, mtime: $base_mtime != $mtime and same atime: $base_atime == $atime"
        return 1
    fi
    rm_test_file
}

function test_update_time_cp_p() {
    describe "Testing update time function cp -p..."

    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    #
    # cp -p -> update ctime, not update atime/mtime
    #
    local TIME_TEST_TEXT_FILE=test-s3fs-time.txt
    cp -p "${TEST_TEXT_FILE}" "${TIME_TEST_TEXT_FILE}"
    local atime; atime=$(get_atime "${TIME_TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TIME_TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TIME_TEST_TEXT_FILE}")
    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
       echo "cp with -p option expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi
    rm_test_file
    rm_test_file "${TIME_TEST_TEXT_FILE}"
}

function test_update_time_mv() {
    describe "Testing update time function mv..."

    local t0=1000000000  # 9 September 2001
    local OBJECT_NAME; OBJECT_NAME=$(basename "${PWD}")/"${TEST_TEXT_FILE}"
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"
    local base_atime; base_atime=$(get_atime "${TEST_TEXT_FILE}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_TEXT_FILE}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_TEXT_FILE}")

    #
    # mv -> update ctime, not update atime/mtime
    #
    local TIME2_TEST_TEXT_FILE=test-s3fs-time2.txt
    mv "${TEST_TEXT_FILE}" "${TIME2_TEST_TEXT_FILE}"
    local atime; atime=$(get_atime "${TIME2_TEST_TEXT_FILE}")
    local ctime; ctime=$(get_ctime "${TIME2_TEST_TEXT_FILE}")
    local mtime; mtime=$(get_mtime "${TIME2_TEST_TEXT_FILE}")
    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
       echo "mv expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi

    rm_test_file "${TIME_TEST_TEXT_FILE}"
    rm_test_file "${TIME2_TEST_TEXT_FILE}"
}

# [NOTE]
# See the description of test_update_time () for notes about the
# "touch -a" command and atime.
#
function test_update_directory_time_chmod() {
    describe "Testing update time for directory mv..."

    #
    # create the directory and sub-directory and a file in directory
    #
    local t0=1000000000  # 9 September 2001
    local DIRECTORY_NAME; DIRECTORY_NAME=$(basename "${PWD}")/"${TEST_DIR}"
    s3_cp "${TEST_BUCKET_1}/${DIRECTORY_NAME}/" --header "Content-Type: application/x-directory" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}" < /dev/null

    local base_atime; base_atime=$(get_atime "${TEST_DIR}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_DIR}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_DIR}")

    #
    # chmod -> update only ctime
    #
    chmod 0777 "${TEST_DIR}"
    local atime; atime=$(get_atime "${TEST_DIR}")
    local ctime; ctime=$(get_ctime "${TEST_DIR}")
    local mtime; mtime=$(get_mtime "${TEST_DIR}")
    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
       echo "chmod expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi

    rm -rf "${TEST_DIR}"
}

function test_update_directory_time_chown {
    describe "Testing update time for directory chown..."

    local t0=1000000000  # 9 September 2001
    local DIRECTORY_NAME; DIRECTORY_NAME=$(basename "${PWD}")/"${TEST_DIR}"
    s3_cp "${TEST_BUCKET_1}/${DIRECTORY_NAME}/" --header "Content-Type: application/x-directory" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}" < /dev/null

    local base_atime; base_atime=$(get_atime "${TEST_DIR}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_DIR}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_DIR}")
    #
    # chown -> update only ctime
    #
    chown $UID "${TEST_DIR}"
    local atime; atime=$(get_atime "${TEST_DIR}")
    local ctime; ctime=$(get_ctime "${TEST_DIR}")
    local mtime; mtime=$(get_mtime "${TEST_DIR}")

    if ! grep -q Darwin <<< "$(uname)"; then
        if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
           echo "chown expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
           return 1
        fi
    else
        # [NOTE]
        # FUSE-T drops chown to a user or group that has a macOS account,
        # such as the current UID, so no time changes.
        # https://github.com/macos-fuse-t/fuse-t/issues/130
        #
        if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" != "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
            echo "chown expected same ctime: $base_ctime == $ctime, mtime: $base_mtime == $mtime and atime: $base_atime == $atime"
            return 1
        fi
    fi

    rm -rf "${TEST_DIR}"
}

function test_update_directory_time_set_xattr {
    describe "Testing update time for directory set_xattr..."

    local t0=1000000000  # 9 September 2001
    local DIRECTORY_NAME; DIRECTORY_NAME=$(basename "${PWD}")/"${TEST_DIR}"
    s3_cp "${TEST_BUCKET_1}/${DIRECTORY_NAME}/" --header "Content-Type: application/x-directory" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}" < /dev/null

    local base_atime; base_atime=$(get_atime "${TEST_DIR}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_DIR}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_DIR}")
    #
    # set_xattr -> update only ctime
    #
    set_xattr key value "${TEST_DIR}"
    local atime; atime=$(get_atime "${TEST_DIR}")
    local ctime; ctime=$(get_ctime "${TEST_DIR}")
    local mtime; mtime=$(get_mtime "${TEST_DIR}")

    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
       echo "set_xattr expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi

    rm -rf "${TEST_DIR}"
}

function test_update_directory_time_touch {
    describe "Testing update time for directory touch..."

    local t0=1000000000  # 9 September 2001
    local DIRECTORY_NAME; DIRECTORY_NAME=$(basename "${PWD}")/"${TEST_DIR}"
    s3_cp "${TEST_BUCKET_1}/${DIRECTORY_NAME}/" --header "Content-Type: application/x-directory" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}" < /dev/null

    local base_atime; base_atime=$(get_atime "${TEST_DIR}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_DIR}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_DIR}")
    #
    # touch -> update ctime/atime/mtime
    #
    touch "${TEST_DIR}"
    local atime; atime=$(get_atime "${TEST_DIR}")
    local ctime; ctime=$(get_ctime "${TEST_DIR}")
    local mtime; mtime=$(get_mtime "${TEST_DIR}")
    if [ "${base_atime}" = "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" = "${mtime}" ]; then
       echo "touch expected updated ctime: $base_ctime != $ctime, mtime: $base_mtime != $mtime, atime: $base_atime != $atime"
       return 1
    fi

    rm -rf "${TEST_DIR}"
}

function test_update_directory_time_touch_a {
    describe "Testing update time for directory touch -a..."

    local t0=1000000000  # 9 September 2001
    local DIRECTORY_NAME; DIRECTORY_NAME=$(basename "${PWD}")/"${TEST_DIR}"
    s3_cp "${TEST_BUCKET_1}/${DIRECTORY_NAME}/" --header "Content-Type: application/x-directory" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}" < /dev/null

    local base_atime; base_atime=$(get_atime "${TEST_DIR}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_DIR}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_DIR}")
    #
    # "touch -a" -> update ctime/atime, not update mtime
    #
    touch -a "${TEST_DIR}"
    local atime; atime=$(get_atime "${TEST_DIR}")
    local ctime; ctime=$(get_ctime "${TEST_DIR}")
    local mtime; mtime=$(get_mtime "${TEST_DIR}")

    if [ "${base_atime}" = "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
        echo "touch with -a option expected updated ctime: $base_ctime != $ctime, atime: $base_atime != $atime and same mtime: $base_mtime == $mtime"
        return 1
    fi

    rm -rf "${TEST_DIR}"
}

function test_update_directory_time_subdir() {
    describe "Testing update time for directory subdirectory..."

    local TIME_TEST_SUBDIR="${TEST_DIR}/testsubdir"
    local TIME_TEST_FILE_INDIR="${TEST_DIR}/testfile"
    local t0=1000000000  # 9 September 2001
    local OBJECT_PREFIX; OBJECT_PREFIX=$(basename "${PWD}")
    s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/${TEST_DIR}/" --header "Content-Type: application/x-directory" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}" < /dev/null
    s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/${TIME_TEST_SUBDIR}/" --header "Content-Type: application/x-directory" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}" < /dev/null
    echo data | s3_cp "${TEST_BUCKET_1}/${OBJECT_PREFIX}/${TIME_TEST_FILE_INDIR}" --header "x-amz-meta-atime: ${t0}" --header "x-amz-meta-ctime: ${t0}" --header "x-amz-meta-mtime: ${t0}"

    local base_atime;    base_atime=$(get_atime "${TEST_DIR}")
    local base_ctime;    base_ctime=$(get_ctime "${TEST_DIR}")
    local base_mtime;    base_mtime=$(get_mtime "${TEST_DIR}")
    local subdir_atime;  subdir_atime=$(get_atime "${TIME_TEST_SUBDIR}")
    local subdir_ctime;  subdir_ctime=$(get_ctime "${TIME_TEST_SUBDIR}")
    local subdir_mtime;  subdir_mtime=$(get_mtime "${TIME_TEST_SUBDIR}")
    local subfile_atime; subfile_atime=$(get_atime "${TIME_TEST_FILE_INDIR}")
    local subfile_ctime; subfile_ctime=$(get_ctime "${TIME_TEST_FILE_INDIR}")
    local subfile_mtime; subfile_mtime=$(get_mtime "${TIME_TEST_FILE_INDIR}")
    #
    # mv -> update ctime, not update atime/mtime for target directory
    #       not update any for sub-directory and a file
    #
    local TIME_TEST_DIR=timetestdir
    local TIME2_TEST_SUBDIR="${TIME_TEST_DIR}/testsubdir"
    local TIME2_TEST_FILE_INDIR="${TIME_TEST_DIR}/testfile"
    mv "${TEST_DIR}" "${TIME_TEST_DIR}"
    local atime; atime=$(get_atime "${TIME_TEST_DIR}")
    local ctime; ctime=$(get_ctime "${TIME_TEST_DIR}")
    local mtime; mtime=$(get_mtime "${TIME_TEST_DIR}")
    if [ "${base_atime}" != "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" != "${mtime}" ]; then
       echo "mv expected updated ctime: $base_ctime != $ctime and same mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi
    atime=$(get_atime "${TIME2_TEST_SUBDIR}")
    ctime=$(get_ctime "${TIME2_TEST_SUBDIR}")
    mtime=$(get_mtime "${TIME2_TEST_SUBDIR}")
    if [ "${subdir_atime}" != "${atime}" ] || [ "${subdir_ctime}" != "${ctime}" ] || [ "${subdir_mtime}" != "${mtime}" ]; then
       echo "mv for sub-directory expected same ctime: $subdir_ctime == $ctime, mtime: $subdir_mtime == $mtime, atime: $subdir_atime == $atime"
       return 1
    fi
    atime=$(get_atime "${TIME2_TEST_FILE_INDIR}")
    ctime=$(get_ctime "${TIME2_TEST_FILE_INDIR}")
    mtime=$(get_mtime "${TIME2_TEST_FILE_INDIR}")
    if [ "${subfile_atime}" != "${atime}" ] || [ "${subfile_ctime}" != "${ctime}" ] || [ "${subfile_mtime}" != "${mtime}" ]; then
       echo "mv for a file in directory expected same ctime: $subfile_ctime == $ctime, mtime: $subfile_mtime == $mtime, atime: $subfile_atime == $atime"
       return 1
    fi

    rm -rf "${TIME_TEST_SUBDIR}"
    rm -rf "${TIME_TEST_DIR}"
    rm -rf "${TEST_DIR}"
}

# [NOTE]
# This test changes the file mode while creating/editing a new file,
# and finally closes it.
# Test with the sed command as it occurs when in place mode of the sed
# command. (If trying it with a standard C function(and shell script),
# it will be not the same result of sed, so sed is used.)
#
function test_update_chmod_opened_file() {
    describe "Testing create, modify the file by sed in place mode"

    # test file
    local BEFORE_STRING_DATA; BEFORE_STRING_DATA="sed in place test : BEFORE DATA"
    local AFTER_STRING_DATA;  AFTER_STRING_DATA="sed in place test : AFTER DATA"
    echo "${BEFORE_STRING_DATA}" > "${TEST_TEXT_FILE}"

    # sed in place
    sed -i -e 's/BEFORE DATA/AFTER DATA/g' "${TEST_TEXT_FILE}"

    # compare result
    local RESULT_STRING; RESULT_STRING=$(cat "${TEST_TEXT_FILE}")

    if [ -z "${RESULT_STRING}" ] || [ "${RESULT_STRING}" != "${AFTER_STRING_DATA}" ]; then
       echo "the file conversion by sed in place command failed."
       return 1
    fi

    # clean up
    rm_test_file "${ALT_TEST_TEXT_FILE}"
}

function test_update_parent_directory_time_sub() {
    if [ $# -ne 1 ]; then
        echo "Internal error: parameter is wrong."
        return 1
    fi

    # [NOTE]
    # Skip test for mknod/mkfifo command.
    # If run them, ctime/mtime of the parent directory will be updated.
    #
    local TEST_PARENTDIR_PARENT="${1}"
    local TEST_PARENTDIR_FILE="${TEST_PARENTDIR_PARENT}/testfile"
    local TEST_PARENTDIR_SYMFILE_BASE="testfile2"
    local TEST_PARENTDIR_FILE_MV="${TEST_PARENTDIR_PARENT}/${TEST_PARENTDIR_SYMFILE_BASE}"
    local TEST_PARENTDIR_SYMFILE="${TEST_PARENTDIR_PARENT}/symfile"
    local TEST_PARENTDIR_SYMFILE_MV="${TEST_PARENTDIR_PARENT}/symfile2"
    local TEST_PARENTDIR_DIR="${TEST_PARENTDIR_PARENT}/testdir"
    local TEST_PARENTDIR_DIR_MV="${TEST_PARENTDIR_PARENT}/testdir2"

    #
    # Create file -> Update parent directory's mtime/ctime
    #
    local base_atime; base_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    touch "${TEST_PARENTDIR_FILE}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "creating file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Update file -> Not update parent directory's atime/mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    touch "${TEST_PARENTDIR_FILE}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" != "${after_ctime}" ] || [ "${base_mtime}" != "${after_mtime}" ]; then
        echo "updating file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} == ${after_ctime} ), mtime( ${base_mtime} == ${after_mtime} )"
        return 1
    fi

    #
    # Rename file -> Update parent directory's mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    mv "${TEST_PARENTDIR_FILE}" "${TEST_PARENTDIR_FILE_MV}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "renaming file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Create symbolic link -> Update parent directory's mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    ln -s "${TEST_PARENTDIR_SYMFILE_BASE}" "${TEST_PARENTDIR_SYMFILE}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "creating symbolic file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Update symbolic file -> Not update parent directory's atime/mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    touch "${TEST_PARENTDIR_SYMFILE}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" != "${after_ctime}" ] || [ "${base_mtime}" != "${after_mtime}" ]; then
        echo "updating symbolic file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} == ${after_ctime} ), mtime( ${base_mtime} == ${after_mtime} )"
        return 1
    fi

    #
    # Rename symbolic link -> Update parent directory's mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    mv "${TEST_PARENTDIR_SYMFILE}" "${TEST_PARENTDIR_SYMFILE_MV}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "renaming symbolic file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Delete symbolic link -> Update parent directory's mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    rm "${TEST_PARENTDIR_SYMFILE_MV}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "deleting symbolic file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Delete file -> Update parent directory's mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    rm "${TEST_PARENTDIR_FILE_MV}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "deleting file expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Create directory -> Update parent directory's mtime/ctime
    #
    local base_atime; base_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local base_ctime; base_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local base_mtime; base_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    mkdir "${TEST_PARENTDIR_DIR}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "creating directory expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Update directory -> Not update parent directory's atime/mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    touch "${TEST_PARENTDIR_DIR}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" != "${after_ctime}" ] || [ "${base_mtime}" != "${after_mtime}" ]; then
        echo "updating directory expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} == ${after_ctime} ), mtime( ${base_mtime} == ${after_mtime} )"
        return 1
    fi

    #
    # Rename directory -> Update parent directory's mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    mv "${TEST_PARENTDIR_DIR}" "${TEST_PARENTDIR_DIR_MV}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "renaming directory expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    #
    # Delete directory -> Update parent directory's mtime/ctime
    #
    base_atime="${after_atime}"
    base_ctime="${after_ctime}"
    base_mtime="${after_mtime}"

    rm -r "${TEST_PARENTDIR_DIR_MV}"

    local after_atime; after_atime=$(get_atime "${TEST_PARENTDIR_PARENT}")
    local after_ctime; after_ctime=$(get_ctime "${TEST_PARENTDIR_PARENT}")
    local after_mtime; after_mtime=$(get_mtime "${TEST_PARENTDIR_PARENT}")

    if [ "${base_atime}" != "${after_atime}" ] || [ "${base_ctime}" = "${after_ctime}" ] || [ "${base_mtime}" = "${after_mtime}" ]; then
        echo "deleting directory expected updating ctime/mtime: atime( ${base_atime} == ${after_atime} ), ctime( ${base_ctime} != ${after_ctime} ), mtime( ${base_mtime} != ${after_mtime} )"
        return 1
    fi

    return 0
}

function test_update_parent_directory_time() {
    describe "Testing update time of parent directory..."

    #
    # Test sub directory
    #
    mk_test_dir
    if ! test_update_parent_directory_time_sub "${TEST_DIR}"; then
        echo "failed test about updating time of parent directory: ${TEST_DIR}"
        return 1
    fi
    rm -rf "${TEST_DIR}"

    #
    # Test bucket top directory
    #
    # [NOTE]
    # The current directory for test execution is "<mount point>/testrun-xxxx".
    # This test checks in the directory at the top of the bucket.
    #
    if ! test_update_parent_directory_time_sub ".."; then
        echo "failed test about updating time of parent directory: ${TEST_DIR}"
        return 1
    fi

    return 0
}

function test_rm_rf_dir {
   describe "Test that rm -rf will remove directory with contents ..."
   # Create a dir with some files and directories
   mkdir dir1
   mkdir dir1/dir2
   touch dir1/file1
   touch dir1/dir2/file2

   # Remove the dir with recursive rm
   rm -rf dir1

   if [ -e dir1 ]; then
       echo "rm -rf did not remove $PWD/dir1"
       return 1
   fi
}

function test_posix_acl {
    describe "Testing posix acl function ..."

    #------------------------------------------------------
    # Directory
    #------------------------------------------------------
    local POSIX_ACL_TEST_DIR1="posix_acl_dir1"
    local POSIX_ACL_TEST_DIR2="posix_acl_dir2"
    rm -rf "${POSIX_ACL_TEST_DIR1}"
    rm -rf "${POSIX_ACL_TEST_DIR2}"

    mkdir "${POSIX_ACL_TEST_DIR1}"

    # [NOTE]
    # Let the target username be "root".
    # On some systems the USER environment variable may be
    # empty, so using ${USER} will not give an accurate test.
    #
    TARGET_ACL_USER="root"

    #
    # Set posix acl(not default)
    #
    setfacl -m "u:${TARGET_ACL_USER}:rwx" "${POSIX_ACL_TEST_DIR1}"
    if ! grep -q "^user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_DIR1}")"; then
       echo "Could not set posix acl(not default) to ${POSIX_ACL_TEST_DIR1} directory"
       return 1
    fi

    #
    # Set posix acl(default)
    #
    setfacl -d -m "u:${TARGET_ACL_USER}:rwx" "${POSIX_ACL_TEST_DIR1}"
    if ! grep -q "^default:user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_DIR1}")"; then
       echo "Could not set posix acl(default) to ${POSIX_ACL_TEST_DIR1} directory"
       return 1
    fi

    #
    # Rename
    #
    mv "${POSIX_ACL_TEST_DIR1}" "${POSIX_ACL_TEST_DIR2}"
    if ! grep -q "^user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not move with posix acl(not default) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi
    if ! grep -q "^default:user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not move with posix acl(default) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi

    #
    # Copy with permission
    #
    cp -Rp "${POSIX_ACL_TEST_DIR2}" "${POSIX_ACL_TEST_DIR1}"
    if ! grep -q "^user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_DIR1}")"; then
       echo "Could not copy with posix acl(not default) to ${POSIX_ACL_TEST_DIR1} directory"
       return 1
    fi
    if ! grep -q "^default:user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_DIR1}")"; then
       echo "Could not copy with posix acl(default) to ${POSIX_ACL_TEST_DIR1} directory"
       return 1
    fi

    #
    # Overwrite posix acl(not default)
    #
    setfacl -m "u:${TARGET_ACL_USER}:r-x" "${POSIX_ACL_TEST_DIR2}"
    if ! grep -q "^user:${TARGET_ACL_USER}:r-x" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not set posix acl(not default) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi

    #
    # Overwrite posix acl(default)
    #
    setfacl -d -m "u:${TARGET_ACL_USER}:r-x" "${POSIX_ACL_TEST_DIR2}"
    if ! grep -q "^default:user:${TARGET_ACL_USER}:r-x" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not set posix acl(default) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi

    #
    # Remove posix acl(default)
    #
    setfacl -k "${POSIX_ACL_TEST_DIR2}"
    if grep -q "^default:user:${TARGET_ACL_USER}" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not remove posix acl(default) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi

    #
    # Remove posix acl(all)
    #
    setfacl -b "${POSIX_ACL_TEST_DIR2}"
    if grep -q "^user:${TARGET_ACL_USER}" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not remove posix acl(all) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi

    #
    # Copy without permission
    #
    rm -rf "${POSIX_ACL_TEST_DIR2}"
    cp -R "${POSIX_ACL_TEST_DIR1}" "${POSIX_ACL_TEST_DIR2}"
    if grep -q "^default:user:${TARGET_ACL_USER}" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not copy without posix acl(default) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi
    if grep -q "^user:${TARGET_ACL_USER}" <<< "$(getfacl "${POSIX_ACL_TEST_DIR2}")"; then
       echo "Could not copy without posix acl(all) to ${POSIX_ACL_TEST_DIR2} directory"
       return 1
    fi

    #------------------------------------------------------
    # File
    #------------------------------------------------------
    local POSIX_ACL_TEST_FILE1="posix_acl_dir1/posix_acl_file1"
    local POSIX_ACL_TEST_FILE2="posix_acl_dir1/posix_acl_file2"
    local POSIX_ACL_TEST_FILE3="posix_acl_dir2/posix_acl_file3"
    local POSIX_ACL_TEST_FILE4="posix_acl_dir2/posix_acl_file4"
    touch "${POSIX_ACL_TEST_FILE1}"

    #
    # Check default inherited posix acl
    #
    if ! grep -q "^user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_FILE1}")"; then
       echo "Could not set posix acl(inherited default) to ${POSIX_ACL_TEST_FILE1} file"
       return 1
    fi

    #
    # Overwrite posix acl
    #
    setfacl -m "u:${TARGET_ACL_USER}:r-x" "${POSIX_ACL_TEST_FILE1}"
    if ! grep -q "^user:${TARGET_ACL_USER}:r-x" <<< "$(getfacl "${POSIX_ACL_TEST_FILE1}")"; then
       echo "Could not overwrite posix acl to ${POSIX_ACL_TEST_FILE1} file"
       return 1
    fi

    #
    # Rename
    #
    mv "${POSIX_ACL_TEST_FILE1}" "${POSIX_ACL_TEST_FILE2}"
    if ! grep -q "^user:${TARGET_ACL_USER}:r-x" <<< "$(getfacl "${POSIX_ACL_TEST_FILE2}")"; then
       echo "Could not move with posix acl to ${POSIX_ACL_TEST_FILE2} file"
       return 1
    fi

    #
    # Copy with permission
    #
    cp -p "${POSIX_ACL_TEST_FILE2}" "${POSIX_ACL_TEST_FILE1}"
    if ! grep -q "^user:${TARGET_ACL_USER}:r-x" <<< "$(getfacl "${POSIX_ACL_TEST_FILE1}")"; then
       echo "Could not copy with posix acl to ${POSIX_ACL_TEST_FILE1} file"
       return 1
    fi

    #
    # Remove posix acl
    #
    setfacl -b "${POSIX_ACL_TEST_FILE2}"
    if grep -q "^default:user:${TARGET_ACL_USER}" <<< "$(getfacl "${POSIX_ACL_TEST_FILE2}")"; then
       echo "Could not remove posix acl to ${POSIX_ACL_TEST_FILE2} file"
       return 1
    fi

    #
    # Copy without permission(set parent directory default acl)
    #
    rm -f "${POSIX_ACL_TEST_FILE2}"
    cp "${POSIX_ACL_TEST_FILE1}" "${POSIX_ACL_TEST_FILE2}"
    if ! grep -q "^user:${TARGET_ACL_USER}:rwx" <<< "$(getfacl "${POSIX_ACL_TEST_FILE2}")"; then
       echo "Could not copy without posix acl(inherited parent) to ${POSIX_ACL_TEST_FILE2} file"
       return 1
    fi

    #
    # Copy with permission(to no-acl directory)
    #
    cp -p "${POSIX_ACL_TEST_FILE1}" "${POSIX_ACL_TEST_FILE3}"
    if ! grep -q "^user:${TARGET_ACL_USER}:r-x" <<< "$(getfacl "${POSIX_ACL_TEST_FILE3}")"; then
       echo "Could not copy with posix acl to ${POSIX_ACL_TEST_FILE3} file in no-acl directory"
       return 1
    fi

    #
    # Copy without permission(to no-acl directory)
    #
    cp "${POSIX_ACL_TEST_FILE1}" "${POSIX_ACL_TEST_FILE4}"
    if grep -q "^user:${TARGET_ACL_USER}" <<< "$(getfacl "${POSIX_ACL_TEST_FILE4}")"; then
       echo "Could not copy without posix acl to ${POSIX_ACL_TEST_FILE4} file in no-acl directory"
       return 1
    fi

    rm -rf "${POSIX_ACL_TEST_DIR1}"
    rm -rf "${POSIX_ACL_TEST_DIR2}"
}

function test_copy_file {
   describe "Test simple copy ..."

   dd if=/dev/urandom of=/tmp/simple_file bs=1024 count=1
   cp /tmp/simple_file copied_simple_file
   cmp /tmp/simple_file copied_simple_file

   rm_test_file /tmp/simple_file
   rm_test_file copied_simple_file
}

function test_write_after_seek_ahead {
   describe "Test writes succeed after a seek ahead ..."
   dd if=/dev/zero of=testfile seek=1 count=1 bs=1024
   rm_test_file testfile
}

function test_overwrite_existing_file_range {
    describe "Test overwrite range succeeds ..."
    dd if=<(seq 1000) of="${TEST_TEXT_FILE}"
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=1 count=1 bs=1024 conv=notrunc

    # [NOTE]
    # In ALPINE, comparisons using redirects often fail.
    # Therefore, create a real file for comparison and use it.
    #
    dd if=<(seq 1000) of=/tmp/cmp_base_file
    dd if=/dev/zero of=/tmp/cmp_base_file seek=1 count=1 bs=1024 conv=notrunc

    cmp "${TEST_TEXT_FILE}" /tmp/cmp_base_file

    rm_test_file /tmp/cmp_base_file
    rm_test_file
}

function test_concurrent_directory_updates {
    describe "Test concurrent updates to a directory ..."
    for i in $(seq 5); do
        echo foo > "${i}"
    done
    for _ in $(seq 10); do
        for i in $(seq 5); do
            local file
            # shellcheck disable=SC2012,SC2046
            file=$(ls $(seq 5) | sed -n "$((RANDOM % 5 + 1))p")
            cat "${file}" >/dev/null || true
            rm -f "${file}"
            echo "foo" > "${file}" || true
        done &
    done
    wait
    # shellcheck disable=SC2046
    rm -f $(seq 5)
}

function test_concurrent_reads {
    describe "Test concurrent reads from a file ..."
    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEST_TEXT_FILE}"
    for _ in $(seq 10); do
        dd if="${TEST_TEXT_FILE}" of=/dev/null seek=$((RANDOM % BIG_FILE_LENGTH)) count=16 bs=1024 &
    done
    wait
    rm_test_file
}

function test_concurrent_writes {
    describe "Test concurrent writes to a file ..."

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEST_TEXT_FILE}"

    NUM_PROCS=10
    PIDS=()
    for _ in $(seq "${NUM_PROCS}"); do
        dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=$((RANDOM % BIG_FILE_LENGTH)) count=16 bs=1024 conv=notrunc &
        PIDS+=($!)
    done

    GRC=0
    for PID in "${PIDS[@]}"; do
        wait "${PID}"
        RC=$?
        [ $RC -ne 0 ] && GRC="${RC}"
    done
    rm_test_file

    if [ "${GRC}" -ne 0 ]; then
        echo "unexpected return code: $GRC"
        return 1
    fi
}

function test_open_second_fd {
    describe "read from an open fd ..."
    rm_test_file second_fd_file

    local RESULT
    # shellcheck disable=SC2094
    RESULT=$( (echo foo ; wc -c < second_fd_file >&2) 2>& 1>second_fd_file)
    if [ "${RESULT}" -ne 4 ]; then
        echo "size mismatch, expected: 4, was: ${RESULT}"
        return 1
    fi
    rm_test_file second_fd_file
}

function test_write_multiple_offsets {
    describe "test writing to multiple offsets ..."
    ../../write_multiblock -f "${TEST_TEXT_FILE}" -p "1024:1" -p "$((16 * 1024 * 1024)):1" -p "$((18 * 1024 * 1024)):1"
    rm_test_file "${TEST_TEXT_FILE}"
}

function test_write_multiple_offsets_backwards {
    describe "test writing to multiple offsets ..."
    ../../write_multiblock -f "${TEST_TEXT_FILE}" -p "$((20 * 1024 * 1024 + 1)):1" -p "$((10 * 1024 * 1024)):1"
    rm_test_file "${TEST_TEXT_FILE}"
}

function test_clean_up_cache() {
    describe "Test clean up cache ..."

    local dir="many_files"
    local count=25
    mkdir -p "${dir}"

    for x in $(seq "${count}"); do
        ../../junk_data 10485760 > "${dir}"/file-"${x}"
    done

    local file_list=("${dir}"/*);
    local file_cnt="${#file_list[@]}"
    if [ "${file_cnt}" != "${count}" ]; then
        echo "Expected $count files but got ${file_cnt}"
        echo "Files: " "${file_list[@]}"
        rm -rf "${dir}"
        return 1
    fi
    local CACHE_DISK_AVAIL_SIZE; CACHE_DISK_AVAIL_SIZE=$(get_disk_avail_size "${CACHE_DIR}")
    if [ "${CACHE_DISK_AVAIL_SIZE}" -lt "${ENSURE_DISKFREE_SIZE}" ];then
        echo "Cache disk avail size:${CACHE_DISK_AVAIL_SIZE} less than ensure_diskfree size:${ENSURE_DISKFREE_SIZE}"
        rm -rf "${dir}"
        return 1
    fi
    rm -rf "${dir}"
}

function test_content_type() {
    describe "Test Content-Type detection ..."

    local DIR_NAME; DIR_NAME=$(basename "${PWD}")

    touch "test.txt"
    check_content_type "${DIR_NAME}/test.txt" "text/plain"

    touch "test.jpg"
    check_content_type "${DIR_NAME}/test.jpg" "image/jpeg"

    touch "test.bin"
    check_content_type "${DIR_NAME}/test.bin" "application/octet-stream"

    mkdir "test.dir"
    check_content_type "${DIR_NAME}/test.dir/" "application/x-directory"

    rm -f test.txt
    rm -f test.jpg
    rm -f test.bin
    rm -rf test.dir
}

# create more files than -o max_stat_cache_size
function test_truncate_cache() {
    describe "Test make cache files over max cache file size ..."

    for dir in $(seq 2); do
        mkdir "${dir}"
        for file in $(seq 75); do
            touch "${dir}/${file}"
        done

        ls "${dir}"
    done

    # shellcheck disable=SC2046
    rm -rf $(seq 2)
}

function test_cache_file_stat() {
    describe "Test cache file stat ..."

    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${BIG_FILE}"

    #
    # The first argument of the script is "testrun-<random>" the directory name.
    #
    local CACHE_TESTRUN_DIR=$1

    #
    # get cache file inode number
    #
    local CACHE_FILE_INODE
    CACHE_FILE_INODE=$(get_inode "${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${BIG_FILE}")
    if [ -z "${CACHE_FILE_INODE}" ]; then
        echo "Not found cache file or failed to get inode: ${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${BIG_FILE}"
        return 1;
    fi

    #
    # get lines from cache stat file
    #
    local CACHE_FILE_STAT_LINE_1; CACHE_FILE_STAT_LINE_1=$(sed -n 1p "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${BIG_FILE}")
    local CACHE_FILE_STAT_LINE_2; CACHE_FILE_STAT_LINE_2=$(sed -n 2p "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${BIG_FILE}")
    if [ -z "${CACHE_FILE_STAT_LINE_1}" ] || [ -z "${CACHE_FILE_STAT_LINE_2}" ]; then
        echo "could not get first or second line from cache file stat: ${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${BIG_FILE}"
        return 1;
    fi

    #
    # compare
    #
    if [ "${CACHE_FILE_STAT_LINE_1}" != "${CACHE_FILE_INODE}:${BIG_FILE_LENGTH}" ]; then
        echo "first line(cache file stat) is different: \"${CACHE_FILE_STAT_LINE_1}\" != \"${CACHE_FILE_INODE}:${BIG_FILE_LENGTH}\""
        return 1;
    fi
    if [ "${CACHE_FILE_STAT_LINE_2}" != "0:${BIG_FILE_LENGTH}:1:0" ]; then
        echo "last line(cache file stat) is different: \"${CACHE_FILE_STAT_LINE_2}\" != \"0:${BIG_FILE_LENGTH}:1:0\""
        return 1;
    fi

    #
    # remove cache files directly
    #
    rm -f "${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${BIG_FILE}"
    rm -f "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${BIG_FILE}"

    #
    # write a byte into the middle(not the boundary) of the file
    #
    local CHECK_UPLOAD_OFFSET=$((10 * 1024 * 1024 + 17))
    dd if=/dev/urandom of="${BIG_FILE}" bs=1 count=1 seek="${CHECK_UPLOAD_OFFSET}" conv=notrunc

    #
    # get cache file inode number
    #
    CACHE_FILE_INODE=$(get_inode "${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${BIG_FILE}")
    if [ -z "${CACHE_FILE_INODE}" ]; then
        echo "Not found cache file or failed to get inode: ${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${BIG_FILE}"
        return 1;
    fi

    #
    # get lines from cache stat file
    #
    CACHE_FILE_STAT_LINE_1=$(sed -n 1p "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${BIG_FILE}")
    local CACHE_FILE_STAT_LINE_E; CACHE_FILE_STAT_LINE_E=$(tail -1 "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${BIG_FILE}" 2>/dev/null)
    if [ -z "${CACHE_FILE_STAT_LINE_1}" ] || [ -z "${CACHE_FILE_STAT_LINE_E}" ]; then
        echo "could not get first or end line from cache file stat: ${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${BIG_FILE}"
        return 1;
    fi

    #
    # check first and cache file length from last line
    #
    # we should check all stat lines, but there are cases where the value
    # differs depending on the processing system etc., then the cache file
    # size is calculated and compared.
    #
    local CACHE_LAST_OFFSET; CACHE_LAST_OFFSET=$(echo "${CACHE_FILE_STAT_LINE_E}" | cut -d ":" -f1)
    local CACHE_LAST_SIZE;   CACHE_LAST_SIZE=$(echo "${CACHE_FILE_STAT_LINE_E}" | cut -d ":" -f2)
    local CACHE_TOTAL_SIZE=$((CACHE_LAST_OFFSET + CACHE_LAST_SIZE))

    if [ "${CACHE_FILE_STAT_LINE_1}" != "${CACHE_FILE_INODE}:${BIG_FILE_LENGTH}" ]; then
        echo "first line(cache file stat) is different: \"${CACHE_FILE_STAT_LINE_1}\" != \"${CACHE_FILE_INODE}:${BIG_FILE_LENGTH}\""
        return 1;
    fi
    if [ "${BIG_FILE_LENGTH}" -ne "${CACHE_TOTAL_SIZE}" ]; then
        echo "the file size indicated by the cache stat file is different: \"${BIG_FILE_LENGTH}\" != \"${CACHE_TOTAL_SIZE}\""
        return 1;
    fi

    rm_test_file "${BIG_FILE}"
}

function test_zero_cache_file_stat() {
    describe "Test zero byte cache file stat ..."

    rm_test_file "${TEST_TEXT_FILE}"

    #
    # create empty file
    #
    touch "${TEST_TEXT_FILE}"

    #
    # The first argument of the script is "testrun-<random>" the directory name.
    #
    local CACHE_TESTRUN_DIR=$1

    # [NOTE]
    # The stat file is a one-line text file, expecting for "<inode>:0"(ex. "4543937: 0").
    #
    if ! grep -q ':0$' <<< "$(head -1 "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${TEST_TEXT_FILE}" 2>/dev/null)" 2>/dev/null; then
        echo "The cache file stat after creating an empty file is incorrect : ${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${TEST_TEXT_FILE}"
        return 1;
    fi
    rm_test_file "${TEST_TEXT_FILE}"
}

function test_cache_dir_changeable_by_others() {
    describe "Testing cache directory which other users can change ..."

    # [NOTE]
    # A user who owns the cache directory, or who can write to it while it
    # has no sticky bit, can rename the directories which s3fs makes in it
    # and put symbolic links in place of the cache files.  s3fs must not use
    # the cache directory then, so creating a file fails.  The object may
    # be created before that, so it is removed.
    #
    local CACHE_DIR_MODE; CACHE_DIR_MODE=$(get_permissions "${CACHE_DIR}")

    chmod 0777 "${CACHE_DIR}"
    if (echo "${TEST_TEXT}" > "${TEST_TEXT_FILE}") 2>/dev/null; then
        chmod "${CACHE_DIR_MODE}" "${CACHE_DIR}"
        echo "s3fs used a cache directory which other users can write to: ${CACHE_DIR}"
        return 1
    fi
    rm_test_file

    # With the sticky bit, like /tmp, the cache directory is used.
    chmod 1777 "${CACHE_DIR}"
    mk_test_file
    chmod "${CACHE_DIR_MODE}" "${CACHE_DIR}"
    rm_test_file

    if [ "$(id -u)" -eq 0 ]; then
        local CACHE_DIR_OWNER; CACHE_DIR_OWNER=$(get_user_and_group "${CACHE_DIR}")

        chown 65534 "${CACHE_DIR}"
        if (echo "${TEST_TEXT}" > "${TEST_TEXT_FILE}") 2>/dev/null; then
            chown "${CACHE_DIR_OWNER}" "${CACHE_DIR}"
            echo "s3fs used a cache directory which another user owns: ${CACHE_DIR}"
            return 1
        fi
        chown "${CACHE_DIR_OWNER}" "${CACHE_DIR}"
        rm_test_file
    fi

    # the cache directory is used again
    mk_test_file
    rm_test_file
}

function test_cache_symlinks() {
    describe "Testing symbolic links in the cache directories ..."

    # [NOTE]
    # s3fs does not follow a symbolic link in place of a cache file, or of a
    # directory that s3fs makes in the cache directory, since it could point
    # outside the cache directory.  So creating a file fails, and the file
    # which the link points to is not changed.
    #
    local CACHE_TESTRUN_DIR=$1
    local CACHE_FILE="${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${TEST_TEXT_FILE}"
    local TARGET_FILE="${TEMP_DIR}/${TEST_TEXT_FILE}.target"

    echo "target" > "${TARGET_FILE}"
    mkdir -p "${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}"
    ln -s "${TARGET_FILE}" "${CACHE_FILE}"
    if (echo "${TEST_TEXT}" > "${TEST_TEXT_FILE}") 2>/dev/null; then
        rm -f "${CACHE_FILE}" "${TARGET_FILE}"
        echo "s3fs followed a symbolic link in place of a cache file: ${CACHE_FILE}"
        return 1
    fi
    if [ "$(cat "${TARGET_FILE}")" != "target" ]; then
        rm -f "${CACHE_FILE}" "${TARGET_FILE}"
        echo "s3fs changed the file which a symbolic link in place of a cache file points to: ${TARGET_FILE}"
        return 1
    fi
    rm -f "${CACHE_FILE}" "${TARGET_FILE}"
    rm_test_file

    local BUCKET_CACHE_DIR="${CACHE_DIR}/${TEST_BUCKET_1}"
    mv "${BUCKET_CACHE_DIR}" "${BUCKET_CACHE_DIR}.moved"
    ln -s "${TEST_BUCKET_1}.moved" "${BUCKET_CACHE_DIR}"
    if (echo "${TEST_TEXT}" > "${TEST_TEXT_FILE}") 2>/dev/null; then
        rm -f "${BUCKET_CACHE_DIR}"
        mv "${BUCKET_CACHE_DIR}.moved" "${BUCKET_CACHE_DIR}"
        echo "s3fs used a symbolic link in place of a cache directory: ${BUCKET_CACHE_DIR}"
        return 1
    fi
    rm -f "${BUCKET_CACHE_DIR}"
    mv "${BUCKET_CACHE_DIR}.moved" "${BUCKET_CACHE_DIR}"
    rm_test_file

    # the cache directory is used again
    mk_test_file
    rm_test_file
}

function test_upload_sparsefile {
    describe "Testing upload sparse file ..."

    rm_test_file "${BIG_FILE}"
    rm -f "${TEMP_DIR}/${BIG_FILE}"

    #
    # Make all HOLE file
    #
    "${TRUNCATE_BIN}" "${BIG_FILE}" -s "${BIG_FILE_LENGTH}"

    #
    # Write some bytes to ABOUT middle in the file
    # (Dare to remove the block breaks)
    #
    local WRITE_POS=$((BIG_FILE_LENGTH / 2 - 128))
    echo -n "0123456789ABCDEF" | dd of="${TEMP_DIR}/${BIG_FILE}" bs=1 count=16 seek="${WRITE_POS}" conv=notrunc

    #
    # copy(upload) the file
    #
    cp "${TEMP_DIR}/${BIG_FILE}" "${BIG_FILE}"

    #
    # check
    #
    cmp "${TEMP_DIR}/${BIG_FILE}" "${BIG_FILE}"

    rm_test_file "${BIG_FILE}"
    rm -f "${TEMP_DIR}/${BIG_FILE}"
}

function test_mix_upload_entities() {
    describe "Testing upload sparse files ..."

    #
    # Make test file
    #
    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${BIG_FILE}"

    #
    # If the cache option is enabled, delete the cache of uploaded files.
    #
    if [ -f "${CACHE_DIR}/${TEST_BUCKET_1}/${BIG_FILE}" ]; then
        rm -f "${CACHE_DIR}/${TEST_BUCKET_1}/${BIG_FILE}"
    fi
    if [ -f "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${BIG_FILE}" ]; then
        rm -f "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${BIG_FILE}"
    fi

    #
    # Do a partial write to the file.
    #
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}" bs=1 count=16 seek=0 conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}" bs=1 count=16 seek=8192 conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}" bs=1 count=16 seek=1073152 conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}" bs=1 count=16 seek=26214400 conv=notrunc
    echo -n "0123456789ABCDEF" | dd of="${BIG_FILE}" bs=1 count=16 seek=26222592 conv=notrunc

    rm_test_file "${BIG_FILE}"
}

#
# [NOTE]
# This test temporarily consumes most of the fake_diskfree budget with a
# filler file, so it runs last to avoid influencing other tests.
#
function test_ensurespace_evict_cache_file() {
    describe "Testing cache eviction when disk space is not enough ..."

    local DIR_NAME; DIR_NAME=$(basename "${PWD}")
    local EVICTABLE_FILE="ensurespace-evictable.bin"
    local READ_FILE="ensurespace-read.bin"

    # Each test runs in its own subshell, so this trap deletes the filler
    # even when the test aborts halfway: leaving it would starve all of the
    # following tests of the fake_diskfree budget.
    rm -rf "${CACHE_DIR}/.s3fs_test_tmpdir"
    mkdir -p "${CACHE_DIR}/.s3fs_test_tmpdir"
    trap 'rm -rf "${CACHE_DIR}/.s3fs_test_tmpdir"' EXIT

    #
    # Cache a closed file that the ensure free disk space processing can
    # evict later.
    #
    ../../junk_data $((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT)) > "${TEMP_DIR}/${EVICTABLE_FILE}"
    cp "${TEMP_DIR}/${EVICTABLE_FILE}" "${EVICTABLE_FILE}"
    if [ ! -f "${CACHE_DIR}/${TEST_BUCKET_1}/${DIR_NAME}/${EVICTABLE_FILE}" ]; then
        echo "Expect to find cache file of ${EVICTABLE_FILE}, but it is not found"
        return 1
    fi

    #
    # Create the object to read externally so that s3fs has no cache pages
    # for it.
    #
    ../../junk_data $((26 * 1024 * 1024)) > "${TEMP_DIR}/${READ_FILE}"
    s3_cp "${TEST_BUCKET_1}/${DIR_NAME}/${READ_FILE}" < "${TEMP_DIR}/${READ_FILE}"

    #
    # Consume the fake free disk space(FAKE_FREE_DISK_SIZE) down to about
    # 25MB with real bytes.  The budget is drained by everything written to
    # the cache file system since mounting(in CI a single file system holds
    # the cache directory, TEMP_DIR and the s3proxy object store), so the
    # filler is sized from the free space recorded just before mounting
    # (CACHE_AVAIL_AT_MOUNT) instead of assuming who consumed it.
    #
    local NOW_AVAIL; NOW_AVAIL=$(get_disk_avail_size "${CACHE_DIR}")
    local FILLER_SIZE=$((NOW_AVAIL - CACHE_AVAIL_AT_MOUNT + FAKE_FREE_DISK_SIZE - 25))
    if [ "${FILLER_SIZE}" -gt 0 ]; then
        ../../junk_data $((FILLER_SIZE * 1024 * 1024)) > "${CACHE_DIR}/.s3fs_test_tmpdir/filler"
    fi

    #
    # Read the whole external object.  Loading it needs more cache space
    # than the remaining budget, so s3fs must evict the unused cache file
    # on the way.  A read consumes no disk space besides the cache pages,
    # which keeps this working when other consumers share the file system.
    #
    if ! cmp "${TEMP_DIR}/${READ_FILE}" "${READ_FILE}"; then
        return 1
    fi

    if [ -f "${CACHE_DIR}/${TEST_BUCKET_1}/${DIR_NAME}/${EVICTABLE_FILE}" ]; then
        echo "Expect the cache file of ${EVICTABLE_FILE} to be evicted, but it remains"
        return 1
    fi

    #
    # The evicted file is still readable(downloaded again).
    #
    rm -rf "${CACHE_DIR}/.s3fs_test_tmpdir"
    if ! cmp "${TEMP_DIR}/${EVICTABLE_FILE}" "${EVICTABLE_FILE}"; then
        return 1
    fi

    rm -f "${TEMP_DIR}/${EVICTABLE_FILE}"
    rm -f "${TEMP_DIR}/${READ_FILE}"
    rm_test_file "${EVICTABLE_FILE}"
    rm_test_file "${READ_FILE}"
}

#
# [NOTE]
# This test temporarily consumes most of the fake_diskfree budget with a
# filler file, so it runs near the end to avoid influencing other tests.
#
function test_diskfull_fallback_upload() {
    describe "Testing multipart upload fallback when local disk is full ..."

    local DIR_NAME; DIR_NAME=$(basename "${PWD}")
    local FALLBACK_FILE="diskfull-fallback-test.bin"

    # Each test runs in its own subshell, so this trap deletes the filler
    # even when the test aborts halfway: leaving it would starve all of the
    # following tests of the fake_diskfree budget.
    rm -rf "${CACHE_DIR}/.s3fs_test_diskfull"
    mkdir -p "${CACHE_DIR}/.s3fs_test_diskfull"
    trap 'rm -rf "${CACHE_DIR}/.s3fs_test_diskfull"' EXIT

    #
    # Create the object externally so that s3fs has no local cache pages for it.
    #
    ../../junk_data $((26 * 1024 * 1024)) > "${TEMP_DIR}/${FALLBACK_FILE}"
    s3_cp "${TEST_BUCKET_1}/${DIR_NAME}/${FALLBACK_FILE}" < "${TEMP_DIR}/${FALLBACK_FILE}"

    #
    # Consume the fake free disk space(FAKE_FREE_DISK_SIZE) down to about
    # 25MB with real bytes, leaving less room than loading the whole file
    # locally would need.  The budget is drained by everything written to
    # the cache file system since mounting(in CI a single file system holds
    # the cache directory, TEMP_DIR and the s3proxy object store), so the
    # filler is sized from the free space recorded just before mounting
    # (CACHE_AVAIL_AT_MOUNT) instead of assuming who consumed it.
    #
    local NOW_AVAIL; NOW_AVAIL=$(get_disk_avail_size "${CACHE_DIR}")
    local FILLER_SIZE=$((NOW_AVAIL - CACHE_AVAIL_AT_MOUNT + FAKE_FREE_DISK_SIZE - 25))
    if [ "${FILLER_SIZE}" -gt 0 ]; then
        ../../junk_data $((FILLER_SIZE * 1024 * 1024)) > "${CACHE_DIR}/.s3fs_test_diskfull/filler"
    fi

    #
    # Modify 16 bytes every 4MB through one file descriptor.  The unloaded
    # gaps between the writes are each smaller than the 5MB minimum part
    # size, so the mix upload cannot copy them server-side and must download
    # them, which no longer fits in the cache: s3fs switches to the
    # multipart upload without cache(NoCacheLoadAndPost) mid-write.
    #
    ../../write_multiblock -f "${FALLBACK_FILE}" -f "${TEMP_DIR}/${FALLBACK_FILE}" -p "0:16" -p "$((4 * 1024 * 1024)):16" -p "$((8 * 1024 * 1024)):16" -p "$((12 * 1024 * 1024)):16" -p "$((16 * 1024 * 1024)):16" -p "$((20 * 1024 * 1024)):16" -p "$((24 * 1024 * 1024)):16"

    rm -rf "${CACHE_DIR}/.s3fs_test_diskfull"

    if ! cmp "${TEMP_DIR}/${FALLBACK_FILE}" "${FALLBACK_FILE}"; then
        return 1
    fi

    rm -f "${TEMP_DIR}/${FALLBACK_FILE}"
    rm_test_file "${FALLBACK_FILE}"
}

function test_not_existed_dir_obj() {
    describe "Test not existed directory object..."

    local DIR_NAME; DIR_NAME=$(basename "${PWD}")

    #
    # Create files under not existed directory by aws command
    #
    local OBJECT_NAME_1; OBJECT_NAME_1="${DIR_NAME}/not_existed_dir_single/${TEST_TEXT_FILE}"
    local OBJECT_NAME_2; OBJECT_NAME_2="${DIR_NAME}/not_existed_dir_parent/not_existed_dir_child/${TEST_TEXT_FILE}"
    echo data1 | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME_1}"
    echo data2 | s3_cp "${TEST_BUCKET_1}/${OBJECT_NAME_2}"

    # Top directory
    if ! grep -q '^not_existed_dir_single$' <<< "$(ls -1)"; then
        echo "Expect to find \"not_existed_dir_single\" directory, but it is not found"
        return 1
    fi
    if ! grep -q '^not_existed_dir_parent$' <<< "$(ls -1)"; then
        echo "Expect to find \"not_existed_dir_parent\" directory, but it is not found"
        return 1
    fi

    # Single nest directory
    if ! stat not_existed_dir_single; then
        echo "Expect to find \"not_existed_dir_single\" directory, but it is not found"
        return 1
    fi
    if ! grep -q "^${TEST_TEXT_FILE}\$" <<< "$(ls -1 not_existed_dir_single)"; then
        echo "Expect to find \"not_existed_dir_single/${TEST_TEXT_FILE}\" file, but it is not found"
        return 1
    fi
    if ! grep -q "^not_existed_dir_single/${TEST_TEXT_FILE}\$" <<< "$(ls -1 "not_existed_dir_single/${TEST_TEXT_FILE}")"; then
        echo "Expect to find \"not_existed_dir_single/${TEST_TEXT_FILE}\" file, but it is not found"
        return 1
    fi

    # Double nest directory
    if ! stat not_existed_dir_parent; then
        echo "Expect to find \"not_existed_dir_parent\" directory, but it is not found"
        return 1
    fi
    if ! grep -q '^not_existed_dir_child' <<< "$(ls -1 not_existed_dir_parent)"; then
        echo "Expect to find \"not_existed_dir_parent/not_existed_dir_child\" directory, but it is not found"
        return 1
    fi
    if ! stat not_existed_dir_parent/not_existed_dir_child; then
        echo "Expect to find \"not_existed_dir_parent/not_existed_dir_child\" directory, but it is not found"
        return 1
    fi
    if ! grep -q "^${TEST_TEXT_FILE}\$" <<< "$(ls -1 not_existed_dir_parent/not_existed_dir_child)"; then
        echo "Expect to find \"not_existed_dir_parent/not_existed_dir_child/${TEST_TEXT_FILE}\" directory, but it is not found"
        return 1
    fi
    if ! grep -q "^not_existed_dir_parent/not_existed_dir_child/${TEST_TEXT_FILE}\$" <<< "$(ls -1 "not_existed_dir_parent/not_existed_dir_child/${TEST_TEXT_FILE}")"; then
        echo "Expect to find \"not_existed_dir_parent/not_existed_dir_child/${TEST_TEXT_FILE}\" directory, but it is not found"
        return 1
    fi

    rm -rf not_existed_dir_single
    rm -rf not_existed_dir_parent
}

function is_compat_dir_mount {
    grep -q -E '(^|[ ,])compat_dir([ ,]|$)' <<< "$(s3fs_args)"
}

# Checks that NAME in the current directory is a listed directory.
#
# [NOTE]
# The listing comes first, since looking up NAME caches its stat in s3fs and
# the listing would then show NAME even if s3fs could not find it by itself.
#
function assert_listed_dir {
    local NAME="$1"
    if ! grep -q -x -F "${NAME}" <<< "$(ls -1)"; then
        echo "Expect to list \"${NAME}\", but it is not listed"
        return 1
    fi
    if [ ! -d "${NAME}" ]; then
        echo "Expect \"${NAME}\" to be a directory, but it is not"
        return 1
    fi
}

# Checks that NAME in the current directory neither exists nor is listed.
function assert_not_listed {
    local NAME="$1"
    if [ -e "${NAME}" ]; then
        echo "Expect \"${NAME}\" not to exist, but it does"
        return 1
    fi
    if grep -q -x -F "${NAME}" <<< "$(ls -1)"; then
        echo "Expect not to list \"${NAME}\", but it is listed"
        return 1
    fi
}

# Makes the next listing of the current directory come from s3fs.
#
# [NOTE]
# The macOS NFS client which FUSE-T uses keeps a directory listing for a few
# seconds without asking s3fs again, so it does not show objects which
# another client created after an earlier listing, such as the one at the
# end of the previous test.  Creating and removing a file in the directory
# makes it discard the listing.
#
function discard_listing_cache {
    touch "${TEST_DIR}_discard_listing_cache"
    rm "${TEST_DIR}_discard_listing_cache"
}

#
# Directory objects created by other clients take three forms: "dir/",
# the pre-1.63 "dir" with a directory Content-Type, and "dir_$folder$".
# s3fs recognizes the first two by default and the last only with
# compat_dir.  "$" is percent-encoded in the object URLs.
#
function test_compat_dir_objects() {
    describe "Test directory objects created by other clients with and without compat_dir..."

    local PREFIX; PREFIX=$(basename "${PWD}")
    local SLASH_DIR="${TEST_DIR}_slash"
    local NOSLASH_DIR="${TEST_DIR}_noslash"
    local FOLDER_DIR="${TEST_DIR}_folder"
    local FOLDER_KEY="${PREFIX}/${FOLDER_DIR}_\$folder\$"
    local FOLDER_URL_KEY="${PREFIX}/${FOLDER_DIR}_%24folder%24"

    s3_cp "${TEST_BUCKET_1}/${PREFIX}/${SLASH_DIR}/" --header "Content-Type: application/x-directory" < /dev/null
    s3_cp "${TEST_BUCKET_1}/${PREFIX}/${NOSLASH_DIR}" --header "Content-Type: application/x-directory" < /dev/null
    s3_cp "${TEST_BUCKET_1}/${FOLDER_URL_KEY}" --header "Content-Type: application/octet-stream" < /dev/null
    discard_listing_cache

    assert_listed_dir "${SLASH_DIR}"
    assert_listed_dir "${NOSLASH_DIR}"

    # the "_$folder$" key itself is never shown as a file
    if grep -q -F "\$folder\$" <<< "$(ls -1)"; then
        echo "Expect no \"\$folder\$\" entries to be listed, but found:"
        ls -1
        return 1
    fi

    if is_compat_dir_mount; then
        assert_listed_dir "${FOLDER_DIR}"
    else
        assert_not_listed "${FOLDER_DIR}"
    fi

    # rmdir removes the object of each form
    rmdir "${SLASH_DIR}"
    rmdir "${NOSLASH_DIR}"
    assert_not_listed "${SLASH_DIR}"
    assert_not_listed "${NOSLASH_DIR}"
    if is_compat_dir_mount; then
        rmdir "${FOLDER_DIR}"
        assert_not_listed "${FOLDER_DIR}"
    fi

    local KEYS; KEYS=$(s3_list_keys "${TEST_BUCKET_1}" "${PREFIX}/${TEST_DIR}_")
    if is_compat_dir_mount; then
        if [ -n "${KEYS}" ]; then
            echo "Expect rmdir to remove all directory objects, but found: ${KEYS}"
            return 1
        fi
    else
        # s3fs cannot see the "_$folder$" key, so it must be left alone
        if [ "${KEYS}" != "${FOLDER_KEY}" ]; then
            echo "Expect only \"${FOLDER_KEY}\" to remain, but found: ${KEYS}"
            return 1
        fi
        s3_rm "${TEST_BUCKET_1}/${FOLDER_URL_KEY}"
    fi
}

#
# A "dir_$folder$" directory with children is found through its key prefix
# even without compat_dir, and is listed once.
#
function test_compat_dir_folder_with_children() {
    describe "Test a dir_\$folder\$ directory with children with and without compat_dir..."

    local PREFIX; PREFIX=$(basename "${PWD}")
    local FOLDER_DIR="${TEST_DIR}_folder"
    local FOLDER_URL_KEY="${PREFIX}/${FOLDER_DIR}_%24folder%24"

    s3_cp "${TEST_BUCKET_1}/${FOLDER_URL_KEY}" --header "Content-Type: application/octet-stream" < /dev/null
    echo data | s3_cp "${TEST_BUCKET_1}/${PREFIX}/${FOLDER_DIR}/${TEST_TEXT_FILE}"
    discard_listing_cache

    assert_listed_dir "${FOLDER_DIR}"
    # shellcheck disable=SC2010
    if [ "$(ls -1 | grep -c -x -F "${FOLDER_DIR}")" -ne 1 ]; then
        echo "Expect \"${FOLDER_DIR}\" to be listed once"
        ls -1
        return 1
    fi
    if [ "$(cat "${FOLDER_DIR}/${TEST_TEXT_FILE}")" != "data" ]; then
        echo "Expect to read \"${FOLDER_DIR}/${TEST_TEXT_FILE}\""
        return 1
    fi

    rm -f "${FOLDER_DIR}/${TEST_TEXT_FILE}"
    if is_compat_dir_mount; then
        rmdir "${FOLDER_DIR}"
        assert_not_listed "${FOLDER_DIR}"
    elif [ -d "${FOLDER_DIR}" ]; then
        # update_parent_dir_stat creates a "dir/" object when the file is
        # removed, which keeps the directory visible
        rmdir "${FOLDER_DIR}"
    fi

    # without compat_dir, the "_$folder$" key is invisible once the
    # directory is empty
    s3_rm "${TEST_BUCKET_1}/${FOLDER_URL_KEY}"
    local KEYS; KEYS=$(s3_list_keys "${TEST_BUCKET_1}" "${PREFIX}/${FOLDER_DIR}")
    if [ -n "${KEYS}" ]; then
        echo "Expect no objects to remain, but found: ${KEYS}"
        return 1
    fi
}

function test_cr_filename {
    describe "Testing filename with CR code ..."

    # The following tests create a file, test it, and delete it.
    # So this test just calls the following program.
    #
    ../../cr_filename "${TEST_TEXT_FILE}"
}

#
# This test opens a file and writes multiple sets of data.
# The file is opened only once and multiple blocks of data are written
# to the file descriptor with a gap.
#
# That is, the data sets are written discontinuously.
# The data to be written uses multiple data that is less than or larger
# than the part size of the multi-part upload.
# The gap should be at least the part size of the multi-part upload.
# Write as shown below:
#  <SOF>....<write data>....<write data>....<write data><EOF>
#
# There are two types of tests: new files and existing files.
# For existing files, the file size must be larger than where this test
# writes last position.
#  <SOF>....<write data>....<write data>....<write data>...<EOF>
#
function test_write_data_with_skip() {
    describe "Testing write data block with skipping block..."

    #
    # The first argument of the script is "testrun-<random>" the directory name.
    #
    local CACHE_TESTRUN_DIR=$1

    local _SKIPWRITE_FILE="test_skipwrite"
    local _TMP_SKIPWRITE_FILE="/tmp/${_SKIPWRITE_FILE}"

    #------------------------------------------------------
    # (1) test new file 
    #------------------------------------------------------
    #
    # Clean files
    #
    rm_test_file "${_SKIPWRITE_FILE}"
    rm_test_file "${_TMP_SKIPWRITE_FILE}"

    #
    # Create new file in bucket and temporary directory(/tmp)
    #
    # Writing to the file is as follows:
    #    |<-- skip(12MB) --><-- write(1MB) --><-- skip(22MB)  --><-- write(20MB) --><-- skip(23MB)  --><-- write(1MB) -->| (79MB)
    #
    # As a result, areas that are not written to the file are mixed.
    # The part that is not written has a HOLE that is truncate and filled
    # with 0x00.
    # Assuming that multipart upload is performed on a part-by-part basis,
    # it will be as follows:
    #    part 1)       0x0.. 0x9FFFFF :                      <not write area(0x00)>
    #    part 2)  0xA00000..0x13FFFFF :  0xA00000..0xBFFFFF  <not write area(0x00)>
    #                                    0xC00000..0xCFFFFF  <write area>
    #                                    0xD00000..0x13FFFFF <not write area(0x00)>
    #    part 3) 0x1400000..0x1DFFFFF :                      <not write area(0x00)>
    #    part 4) 0x1E00000..0x27FFFFF : 0x1E00000..0x22FFFFF <not write area(0x00)>
    #                                   0x2300000..0x27FFFFF <write area>
    #    part 5) 0x2800000..0x31FFFFF :                      <write area>
    #    part 6) 0x3200000..0x3BFFFFF : 0x3200000..0x36FFFFF <write area>
    #                                   0x3700000..0x3BFFFFF <not write area(0x00)>
    #    part 7) 0x3C00000..0x45FFFFF :                      <not write area(0x00)>
    #    part 8) 0x4600000..0x4BFFFFF : 0x4600000..0x4AFFFFF <not write area(0x00)>
    #                                   0x4B00000..0x4BFFFFF <write area>
    # 
    ../../write_multiblock -f "${_SKIPWRITE_FILE}" -f "${_TMP_SKIPWRITE_FILE}" -p 12582912:65536 -p 36700160:20971520 -p 78643200:65536

    #
    # delete cache file if using cache
    #
    if grep -q use_cache <<< "$(s3fs_args)"; then
        rm -f "${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${_SKIPWRITE_FILE}"
        rm -f "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${_SKIPWRITE_FILE}"
    fi

    #
    # Compare
    #
    cmp "${_SKIPWRITE_FILE}" "${_TMP_SKIPWRITE_FILE}"

    #------------------------------------------------------
    # (2) test existed file
    #------------------------------------------------------
    # [NOTE]
    # This test uses the file used in the previous test as an existing file.
    #
    if grep -q use_cache <<< "$(s3fs_args)"; then
        rm -f "${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${_SKIPWRITE_FILE}"
        rm -f "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${_SKIPWRITE_FILE}"
    fi

    #
    # Over write data to existed file in bucket and temporary directory(/tmp)
    #
    # Writing to the file is as follows:
    #    |<----------------------------------------------- existed file ----------------------------------------------------------->| (79MB)
    #    |<-- skip(12MB) --><-- write(1MB) --><-- skip(22MB)  --><-- write(20MB) --><-- skip(22MB)  --><-- write(1MB) --><-- 1MB -->| (79MB)
    #
    # As a result, areas that are not written to the file are mixed.
    # The part that is not written has a HOLE that is truncate and filled
    # with 0x00.
    # Assuming that multipart upload is performed on a part-by-part basis,
    # it will be as follows:
    #    part 1)       0x0.. 0x9FFFFF :                      <not write area(0x00)>
    #    part 2)  0xA00000..0x13FFFFF :  0xA00000..0xBFFFFF  <not write area(0x00)>
    #                                    0xC00000..0xCFFFFF  <write area>
    #                                    0xD00000..0x13FFFFF <not write area(0x00)>
    #    part 3) 0x1400000..0x1DFFFFF :                      <not write area(0x00)>
    #    part 4) 0x1E00000..0x27FFFFF : 0x1E00000..0x22FFFFF <not write area(0x00)>
    #                                   0x2300000..0x27FFFFF <write area>
    #    part 5) 0x2800000..0x31FFFFF :                      <write area>
    #    part 6) 0x3200000..0x3BFFFFF : 0x3200000..0x36FFFFF <write area>
    #                                   0x3700000..0x3BFFFFF <not write area(0x00)>
    #    part 7) 0x3C00000..0x45FFFFF :                      <not write area(0x00)>
    #    part 8) 0x4600000..0x4BFFFFF : 0x4600000..0x49FFFFF <not write area(0x00)>
    #    part 8) 0x4600000..0x4BFFFFF : 0x4A00000..0x4AFFFFF <write area>
    #                                   0x4B00000..0x4BFFFFF <not write area(0x00)>
    # 
    ../../write_multiblock -f "${_SKIPWRITE_FILE}" -f "${_TMP_SKIPWRITE_FILE}" -p 12582912:65536 -p 36700160:20971520 -p 77594624:65536

    #
    # delete cache file if using cache
    #
    if grep -q use_cache <<< "$(s3fs_args)"; then
        rm -f "${CACHE_DIR}/${TEST_BUCKET_1}/${CACHE_TESTRUN_DIR}/${_SKIPWRITE_FILE}"
        rm -f "${CACHE_DIR}/.${TEST_BUCKET_1}.stat/${CACHE_TESTRUN_DIR}/${_SKIPWRITE_FILE}"
    fi

    #
    # Compare
    #
    cmp "${_SKIPWRITE_FILE}" "${_TMP_SKIPWRITE_FILE}"

    #
    # Clean files
    #
    rm_test_file "${_SKIPWRITE_FILE}"
    rm_test_file "${_TMP_SKIPWRITE_FILE}"
}

function test_not_boundary_writes {
    describe "Test non-boundary write ..."

    # [MEMO]
    # Files used in this test, multipart related sizes, etc.
    #
    #    Test file size:                25MB(25 * 1024 * 1024)
    #    Multipart size:                10MB
    #    Multipart minimum upload size:  5MB
    #
    # The multipart upload part that should be executed here is as follows:
    #    Part number 1:             0 - 10,485,759 (size = 10MB)
    #    Part number 2:    10,485,760 - 20,971,519 (size = 10MB)
    #    Part number 3:    20,971,520 - 26,214,399 (size =  5MB)
    #
    local BOUNDARY_TEST_FILE_SIZE; BOUNDARY_TEST_FILE_SIZE=$((BIG_FILE_BLOCK_SIZE * BIG_FILE_COUNT))

    ../../junk_data "${BOUNDARY_TEST_FILE_SIZE}" > "${TEST_TEXT_FILE}"

    #
    # Write in First boundary
    #
    # Write 0 - 3,145,727(3MB) : less than the multipart minimum size from the beginning
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=0 count=3 bs=1048576 conv=notrunc

    # Write 0 - 7,340,031(7MB) : multipart exceeding the minimum size from the beginning
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=0 count=7 bs=1048576 conv=notrunc

    # Write 0 - 12,582,911(12MB) : beyond the multipart size boundary from the beginning
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=0 count=12 bs=1048576 conv=notrunc

    #
    # Write in First and second boundary
    #
    # Write 3,145,728 - 4,194,303(1MB) : less than the minimum multipart size from the middle of the first multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=3 count=1 bs=1048576 conv=notrunc

    # Write 3,145,728 - 9,437,183(6MB) : exceeding the minimum multipart size from the middle of the first multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=3 count=6 bs=1048576 conv=notrunc

    # Write 3,145,728 - 12,582,911(9MB) : beyond the multipart boundary from the middle of the first multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=3 count=9 bs=1048576 conv=notrunc

    #
    # Write in Second boundary
    #
    # Write 12,582,912 - 14,680,063(2MB) : below the minimum multipart size from the middle of the multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=12 count=2 bs=1048576 conv=notrunc

    # Write 12,582,912 - 18,874,367(6MB) : data exceeding the minimum multipart size from the middle of the multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=12 count=6 bs=1048576 conv=notrunc

    # Write 12,582,912 - 23,068,671(10MB) : beyond the multipart boundary from the middle of the multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=12 count=10 bs=1048576 conv=notrunc

    # Write 12,582,912 - 26,214,399(13MB) : beyond the multipart boundary(last) from the middle of the multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=12 count=13 bs=1048576 conv=notrunc

    #
    # Write in Last boundary
    #
    # Write 23,068,672 - 24,117,247(1MB) : below the minimum multipart size from the middle of the final multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=22 count=1 bs=1048576 conv=notrunc

    # Write 23,068,672 - 26,214,399(3MB) : beyond the multipart boundary(last) from the middle of the final multipart area
    dd if=/dev/zero of="${TEST_TEXT_FILE}" seek=22 count=3 bs=1048576 conv=notrunc

    rm_test_file
}

function test_chmod_mountpoint {
    describe "Testing chmod to mount point..."

    local MOUNTPOINT_DIR; MOUNTPOINT_DIR=$(cd ..; pwd)

    local ORIGINAL_PERMISSIONS; ORIGINAL_PERMISSIONS=$(get_permissions "${MOUNTPOINT_DIR}")

    chmod 0777 "${MOUNTPOINT_DIR}";

    # if they're the same, we have a problem.
    local CHANGED_PERMISSIONS; CHANGED_PERMISSIONS=$(get_permissions "${MOUNTPOINT_DIR}")
    if [ "${CHANGED_PERMISSIONS}" = "${ORIGINAL_PERMISSIONS}" ]
    then
      echo "Could not modify mount point(${MOUNTPOINT_DIR}) permissions"
      return 1
    fi
}

function test_chown_mountpoint {
    describe "Testing chown mount point..."

    local MOUNTPOINT_DIR; MOUNTPOINT_DIR=$(cd ..; pwd)

    local ORIGINAL_PERMISSIONS
    ORIGINAL_PERMISSIONS=$(get_user_and_group "${MOUNTPOINT_DIR}")

    # [NOTE]
    # Prevents test interruptions due to permission errors, etc.
    # If the chown command fails, an error will occur with the
    # following judgment statement. So skip the chown command error.
    # '|| true' was added due to a problem with MacOS and ensure_diskfree option.
    #
    chown 1000:1000 "${MOUNTPOINT_DIR}" || true

    # if they're the same, we have a problem.
    local CHANGED_PERMISSIONS
    CHANGED_PERMISSIONS=$(get_user_and_group "${MOUNTPOINT_DIR}")
    if [ "${CHANGED_PERMISSIONS}" = "${ORIGINAL_PERMISSIONS}" ]
    then
      if [ "${ORIGINAL_PERMISSIONS}" = "1000:1000" ]
      then
        echo "Could not be strict check because original file permission 1000:1000"
      else
        echo "Could not modify mount point(${MOUNTPOINT_DIR}) ownership($ORIGINAL_PERMISSIONS to 1000:1000)"
        return 1
      fi
    fi
}

function test_time_mountpoint {
    describe "Testing atime/ctime/mtime to mount point..."

    local MOUNTPOINT_DIR; MOUNTPOINT_DIR=$(cd ..; pwd)

    local base_atime; base_atime=$(get_atime "${MOUNTPOINT_DIR}")
    local base_ctime; base_ctime=$(get_ctime "${MOUNTPOINT_DIR}")
    local base_mtime; base_mtime=$(get_mtime "${MOUNTPOINT_DIR}")

    touch "${MOUNTPOINT_DIR}"

    local atime; atime=$(get_atime "${MOUNTPOINT_DIR}")
    local ctime; ctime=$(get_ctime "${MOUNTPOINT_DIR}")
    local mtime; mtime=$(get_mtime "${MOUNTPOINT_DIR}")

    if [ "${base_atime}" = "${atime}" ] || [ "${base_ctime}" = "${ctime}" ] || [ "${base_mtime}" = "${mtime}" ]; then
       echo "chmod expected updated ctime: $base_ctime != $ctime, mtime: $base_mtime == $mtime, atime: $base_atime == $atime"
       return 1
    fi
}

function test_file_names_longer_than_posix() {
    local DIR_NAME; DIR_NAME=$(basename "${PWD}")
    a256="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    #a256="aaaa"

    if ! touch "${a256}"; then
        echo "could not create long file name"
        return 1
    fi
    rm -f "${a256}"

    echo data | s3_cp "${TEST_BUCKET_1}/${DIR_NAME}/${a256}"
    files=(*)
    if [ "${#files[@]}" = 0 ]; then
        echo "failed to list long file name"
        return 1
    fi
    rm -f "${a256}"
}

function test_statvfs() {
    describe "Testing the free/available size on mount point(statvfs)..."

    # [NOTE]
    # The df command result format is different between Linux and macos,
    # but the order of Total/Used/Available size is the same.
    #
    local MOUNTPOINT_DIR; MOUNTPOINT_DIR=$(cd ..; pwd)
    local TOTAL_SIZE
    local USED_SIZE
    local AVAIL_SIZE
    read -r _ TOTAL_SIZE USED_SIZE AVAIL_SIZE _ < <(df "${MOUNTPOINT_DIR}" 2>/dev/null | tail -n +2)

    # [NOTE]
    # In the disk information (statvfs) provided by s3fs, Total size and
    # Available size are always the same and not 0, and used size is always 0.
    #
    if [ -z "${TOTAL_SIZE}" ] || [ -z "${AVAIL_SIZE}" ] || [ -z "${USED_SIZE}" ] || [ "${TOTAL_SIZE}" = "0" ] || [ "${AVAIL_SIZE}" = "0" ] || [ "${TOTAL_SIZE}" != "${AVAIL_SIZE}" ] || [ "${USED_SIZE}" != "0" ]; then
        echo "The result of df <mount point> command is wrong: Total=${TOTAL_SIZE}, Used=${USED_SIZE}, Available=${AVAIL_SIZE}"
        return 1
    fi
}

# [NOTE]
# The tests that a path of PATH_MAX - 1 bytes can be created, mkdir/03.t,
# mkfifo/03.t, rename/02.t, rmdir/03.t and symlink/03.t, are excluded.  Such a
# path is longer than the 1024 bytes that S3 allows in a key, so S3 and, since
# 4.3.0, S3Proxy refuse it, which s3fs reports as ENAMETOOLONG.
#
function test_pjdfstest_chflags() {
    describe "Testing the pjdfstest : chflags..."

    prove -rv ../../pjdfstest/tests/chflags/*.t
}

function test_pjdfstest_chmod() {
    describe "Testing the pjdfstest : chmod..."

    prove -rv ../../pjdfstest/tests/chmod/0[4689].t \
              ../../pjdfstest/tests/chmod/10.t
}

function test_pjdfstest_chown() {
    describe "Testing the pjdfstest : chown..."

    prove -rv ../../pjdfstest/tests/chown/0[4689].t \
              ../../pjdfstest/tests/chown/10.t
}

function test_pjdfstest_ftruncate() {
    describe "Testing the pjdfstest : ftruncate..."

    prove -rv ../../pjdfstest/tests/ftruncate/0[147-9].t \
              ../../pjdfstest/tests/ftruncate/1[0134].t
}

function test_pjdfstest_granular() {
    describe "Testing the pjdfstest : granular..."

    prove -rv ../../pjdfstest/tests/granular/*.t
}

function test_pjdfstest_link() {
    describe "Testing the pjdfstest : link..."

    prove -rv ../../pjdfstest/tests/link/*.t
}

function test_pjdfstest_mkdir() {
    describe "Testing the pjdfstest : mkdir..."

    prove -rv ../../pjdfstest/tests/mkdir/0[47-9].t \
              ../../pjdfstest/tests/mkdir/1[12]*.t
}

function test_pjdfstest_mkfifo() {
    describe "Testing the pjdfstest : mkfifo..."

    prove -rv ../../pjdfstest/tests/mkfifo/0[478].t \
              ../../pjdfstest/tests/mkfifo/1*.t
}

function test_pjdfstest_mknod() {
    describe "Testing the pjdfstest : mknod..."

    prove -rv ../../pjdfstest/tests/mknod/0[479].t \
              ../../pjdfstest/tests/mknod/10.t
}

function test_pjdfstest_open() {
    describe "Testing the pjdfstest : open..."

    prove -rv ../../pjdfstest/tests/open/0[49].t \
              ../../pjdfstest/tests/open/1*.t \
              ../../pjdfstest/tests/open/2[0-134].t
}

function test_pjdfstest_permission() {
    describe "Testing the pjdfstest : permission checks for other users..."

    # [NOTE]
    # Other users must be able to search the mount point.  An earlier mount
    # of the same bucket without allow_other may have stored its mode as
    # 0700, so set it here and restore it afterwards.
    #
    local MOUNTPOINT_DIR; MOUNTPOINT_DIR=$(cd ..; pwd)
    local MOUNTPOINT_MODE; MOUNTPOINT_MODE=$(get_permissions "${MOUNTPOINT_DIR}")
    chmod 755 "${MOUNTPOINT_DIR}"

    local rc=0
    prove -rv ../../pjdfstest/tests/chown/07.t \
              ../../pjdfstest/tests/mkfifo/06.t \
              ../../pjdfstest/tests/mknod/06.t \
              ../../pjdfstest/tests/open/06.t \
              ../../pjdfstest/tests/rmdir/11.t \
              ../../pjdfstest/tests/unlink/11.t \
              ../../pjdfstest/tests/utimensat/07.t || rc=$?

    chmod "${MOUNTPOINT_MODE}" "${MOUNTPOINT_DIR}"
    return "${rc}"
}

function test_pjdfstest_posix_fallocate() {
    describe "Testing the pjdfstest : posix_fallocate..."

    prove -rv ../../pjdfstest/tests/posix_fallocate/*.t
}

function test_pjdfstest_rename() {
    describe "Testing the pjdfstest : rename..."

    prove -rv ../../pjdfstest/tests/rename/0[36-8].t \
              ../../pjdfstest/tests/rename/1[15-9].t \
              ../../pjdfstest/tests/rename/22.t
}

function test_pjdfstest_rmdir() {
    describe "Testing the pjdfstest : rmdir..."

    # TODO: explain exclusions
    # fails with -o use_cache: ../../pjdfstest/tests/rmdir/01.t
    prove -rv ../../pjdfstest/tests/rmdir/0[459].t \
              ../../pjdfstest/tests/rmdir/1[02-5].t
}

function test_pjdfstest_symlink() {
    describe "Testing the pjdfstest : symlink..."

    prove -rv ../../pjdfstest/tests/symlink/0[1479].t \
              ../../pjdfstest/tests/symlink/1*.t
}

function test_pjdfstest_truncate() {
    describe "Testing the pjdfstest : truncate..."

    prove -rv ../../pjdfstest/tests/truncate/0[147-9].t \
              ../../pjdfstest/tests/truncate/1[0134].t
}

function test_pjdfstest_unlink() {
    describe "Testing the pjdfstest : unlink..."

    prove -rv ../../pjdfstest/tests/unlink/0[47-8].t \
              ../../pjdfstest/tests/unlink/1[02-4].t
}

function test_pjdfstest_utimensat() {
    describe "Testing the pjdfstest : utimensat..."

    prove -rv ../../pjdfstest/tests/utimensat/0[1-58-9].t
}

function add_all_tests {
    if grep -q use_cache <<< "$(s3fs_args)"; then
        add_tests test_cache_file_stat
        add_tests test_zero_cache_file_stat
        add_tests test_cache_dir_changeable_by_others
        add_tests test_cache_symlinks
    else
        add_tests test_file_names_longer_than_posix
    fi
    if ! grep -q ensure_diskfree <<< "$(s3fs_args)"; then
        add_tests test_clean_up_cache
    fi
    add_tests test_create_empty_file
    add_tests test_append_file
    add_tests test_truncate_file
    add_tests test_read_after_flush
    add_tests test_truncate_upload
    add_tests test_truncate_empty_file
    add_tests test_truncate_shrink_file
    add_tests test_truncate_grow_file
    add_tests test_truncate_shrink_read_file
    add_tests test_truncate_closed_file
    add_tests test_unlink_open_file
    add_tests test_mv_file
    add_tests test_mv_file_nocache_content
    add_tests test_mv_to_exist_file
    add_tests test_rename_onto_open_file
    add_tests test_mv_empty_directory
    add_tests test_mv_nonempty_directory
    add_tests test_redirects
    add_tests test_mkdir_rmdir
    add_tests test_chmod
    add_tests test_chown
    add_tests test_list
    add_tests test_remove_nonempty_directory
    add_tests test_list_directory_after_failed_rmdir
    add_tests test_rename_directory_after_list
    add_tests test_rename_directory_without_subdir_object
    add_tests test_external_directory_creation
    add_tests test_external_no_slash_directory_object
    add_tests test_chmod_listed_directory_keeps_metadata
    add_tests test_chmod_directory_with_folder_suffix_in_name
    add_tests test_stat_file_with_folder_suffix_in_name
    add_tests test_append_after_missing_folder_suffix_lookup
    add_tests test_external_modification
    add_tests test_external_creation
    add_tests test_read_external_object
    add_tests test_read_external_dir_object
    add_tests test_update_metadata_external_small_object
    add_tests test_update_metadata_external_large_object
    add_tests test_rename_before_close
    add_tests test_multipart_upload
    add_tests test_multipart_copy
    if grep -q multipart_copy_size <<< "$(s3fs_args)"; then
        add_tests test_multipart_copy_chmod
    fi

    add_tests test_multipart_mix
    if grep -q max_dirty_data <<< "$(s3fs_args)"; then
        add_tests test_max_dirty_data_flush
    fi

    add_tests test_utimens_during_multipart
    add_tests test_special_characters
    add_tests test_hardlink

    # [NOTE]
    # FUSE-T follows symlink creation with a chmod on the new link, which
    # s3fs applies to the link object without the S_IFLNK bits, so the link
    # becomes a regular file.  Related Issue #2832.
    # https://github.com/macos-fuse-t/fuse-t/issues/129
    # https://github.com/macos-fuse-t/fuse-t/issues/133
    #
    if ! grep -q Darwin <<< "$(uname)"; then
        add_tests test_symlink
    fi
    # [NOTE]
    # macOS allows mknod(2) of a regular file only for the super-user, and
    # the tests run as an ordinary user.
    #
    if ! grep -q Darwin <<< "$(uname)"; then
        add_tests test_mknod
    fi
    # [NOTE]
    # FUSE-T does not pass extended attributes to the file system.  macOS
    # keeps them in AppleDouble "._" files instead, so this test would not
    # exercise the s3fs xattr handlers.
    # https://github.com/macos-fuse-t/fuse-t/issues/74
    #
    if ! grep -q Darwin <<< "$(uname)"; then
        add_tests test_extended_attributes
    fi
    add_tests test_mtime_file

    add_tests test_update_time_chmod
    add_tests test_update_time_chown
    add_tests test_update_time_xattr
    add_tests test_update_time_touch
    add_tests test_update_time_touch_t
    if ! grep -q -e noatime -e relatime <<< "$(mount -t fuse.s3fs | grep "$TEST_BUCKET_MOUNT_POINT_1 ")" ; then
        add_tests test_update_time_touch_a
    fi
    add_tests test_update_time_append
    add_tests test_update_time_cp_p
    add_tests test_update_time_mv

    add_tests test_update_directory_time_chmod
    add_tests test_update_directory_time_chown
    add_tests test_update_directory_time_touch
    if ! grep -q -e noatime -e relatime <<< "$(mount -t fuse.s3fs | grep "$TEST_BUCKET_MOUNT_POINT_1 ")" ; then
        add_tests test_update_directory_time_touch_a
    fi
    add_tests test_update_directory_time_set_xattr
    add_tests test_update_directory_time_subdir
    add_tests test_update_chmod_opened_file
    if grep -q update_parent_dir_stat <<< "$(s3fs_args)"; then
        if ! grep -q Darwin <<< "$(uname)"; then
            # [NOTE]
            # s3fs updates the parent directory times when the new file is
            # flushed, after the macOS NFS client cached the directory
            # attributes.  The "noattrcache" option does not disable that
            # cache, so the mount root keeps the old times for several
            # seconds.
            # https://github.com/macos-fuse-t/fuse-t/issues/134
            #
            add_tests test_update_parent_directory_time
        fi
    fi
    # [NOTE]
    # Requires the xattr handlers, which are registered only with use_xattr
    # (always passed by start_s3fs).  macOS has no setfacl/getfacl.
    #
    # TODO: Ubuntu 26.10 uses uutils cp, whose cp -r copies POSIX ACLs.
    # Re-enable after a release includes the fix from
    # https://github.com/uutils/coreutils/pull/15398
    #
    if ! grep -q Darwin <<< "$(uname)" && command -v setfacl >/dev/null 2>&1 &&
       ! grep -qx 'VERSION_ID="26.10"' /etc/os-release 2>/dev/null; then
        add_tests test_posix_acl
    fi

    add_tests test_rm_rf_dir
    add_tests test_copy_file
    add_tests test_write_after_seek_ahead
    add_tests test_overwrite_existing_file_range
    add_tests test_concurrent_directory_updates
    add_tests test_concurrent_reads
    add_tests test_concurrent_writes
    add_tests test_open_second_fd
    add_tests test_write_multiple_offsets
    add_tests test_write_multiple_offsets_backwards
    add_tests test_content_type
    add_tests test_truncate_cache
    add_tests test_upload_sparsefile
    add_tests test_mix_upload_entities
    # TODO: investigate why only Alpine cannot see the implicit directory objects.
    if ! test -f /etc/os-release || ! grep -q -i -e 'ID=alpine' -e 'ID="alpine"' /etc/os-release; then
        add_tests test_not_existed_dir_obj
        add_tests test_compat_dir_folder_with_children
    fi
    add_tests test_compat_dir_objects
    add_tests test_cr_filename
    add_tests test_write_data_with_skip
    add_tests test_not_boundary_writes
    if grep -q fake_diskfree <<< "$(s3fs_args)" && ! grep -q streamupload <<< "$(s3fs_args)"; then
        add_tests test_ensurespace_evict_cache_file
        add_tests test_diskfull_fallback_upload
    fi

    # [NOTE]
    # The test on CI will fail depending on the permissions, so skip these(chmod/chown).
    #
    # add_tests test_chmod_mountpoint
    # add_tests test_chown_mountpoint
    add_tests test_time_mountpoint
    add_tests test_statvfs

    if ! grep -q Darwin <<< "$(uname)"; then
        add_tests test_pjdfstest_chflags
        add_tests test_pjdfstest_chmod
        add_tests test_pjdfstest_chown
        add_tests test_pjdfstest_ftruncate
        add_tests test_pjdfstest_granular
        add_tests test_pjdfstest_link
        add_tests test_pjdfstest_mknod
        add_tests test_pjdfstest_open
        # [NOTE]
        # These tests use the mount as other users, who can reach it only
        # with allow_other.
        #
        if grep -q allow_other <<< "$(s3fs_args)"; then
            add_tests test_pjdfstest_permission
        fi
        add_tests test_pjdfstest_posix_fallocate
        add_tests test_pjdfstest_truncate
        # [NOTE]
        # pjdfstest unlink/14.t expects fstat to return st_nlink=0 for a
        # file which was unlinked while open.  With hard_remove, the
        # kernel sends GETATTR without a file handle for a read-only fd
        # and libfuse itself fails the pathless lookup with ESTALE, so
        # this expectation cannot be satisfied.
        if ! grep -q hard_remove <<< "$(s3fs_args)"; then
            add_tests test_pjdfstest_unlink
        fi
        add_tests test_pjdfstest_utimensat

        # [NOTE][TODO]
        # Temporary error workaround in Ubuntu 25.10
        # In Ubuntu 25.10, there are test cases where the request header size exceeds
        # 8192 bytes.
        # Currently bypass running the below tests as s3proxy returns an error response.
        # If s3proxy increases the allowed header size, we will resume these tests.
        #
        if ! ( . /etc/os-release 2>/dev/null && [ "${ID}" = "ubuntu" ] && [ "${VERSION_ID}" = "25.10" ] ); then
            add_tests test_pjdfstest_mkdir
            add_tests test_pjdfstest_mkfifo
            add_tests test_pjdfstest_rename
            add_tests test_pjdfstest_rmdir
            add_tests test_pjdfstest_symlink
        fi
    fi
}

init_suite
add_all_tests
run_suite

#
# Local variables:
# tab-width: 4
# c-basic-offset: 4
# End:
# vim600: expandtab sw=4 ts=4 fdm=marker
# vim<600: expandtab sw=4 ts=4
#
