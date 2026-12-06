/*
 * s3fs - FUSE-based file system backed by Amazon S3
 *
 * Copyright(C) 2014 Andrew Gaul <andrew@gaul.org>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

#include <string>

#include "filetimes.h"
#include "metaheader.h"
#include "test_util.h"

//-------------------------------------------------------------------
// Global variables for test_metaheader
//-------------------------------------------------------------------
bool foreground                   = false;
std::string instance_name;

//
// A time before the epoch is a legitimate timestamp, so it must survive the
// round trip through the metadata headers instead of being treated as a
// missing value and replaced by Last-Modified or by the epoch.
//
static void test_negative_times()
{
    headers_t meta;
    meta["x-amz-meta-mtime"] = "-315619140";     // 1960-01-01
    meta["x-amz-meta-ctime"] = "-315619140";
    meta["x-amz-meta-atime"] = "-315619140";

    ASSERT_EQUALS(static_cast<time_t>(-315619140), get_mtime(meta).tv_sec);
    ASSERT_EQUALS(static_cast<time_t>(-315619140), get_ctime(meta).tv_sec);
    ASSERT_EQUALS(static_cast<time_t>(-315619140), get_atime(meta).tv_sec);

    // nanoseconds are kept alongside a negative number of seconds
    headers_t nsecmeta;
    nsecmeta["x-amz-meta-mtime"] = "-315619140.123";
    ASSERT_EQUALS(static_cast<time_t>(-315619140), get_mtime(nsecmeta).tv_sec);
    ASSERT_EQUALS(static_cast<long>(123), get_mtime(nsecmeta).tv_nsec);
}

//
// An absent header is distinct from a negative one: without overcheck it is
// reported as omitted, and with overcheck it falls back to Last-Modified.
//
static void test_missing_times()
{
    headers_t empty;
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_mtime(empty, false).tv_nsec);
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_ctime(empty, false).tv_nsec);
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_atime(empty, false).tv_nsec);

    headers_t lastmod;
    lastmod["Last-Modified"] = "Mon, 03 Feb 2020 04:05:06 GMT";
    ASSERT_TRUE(0 < get_mtime(lastmod, true).tv_sec);

    //
    // With overcheck and no Last-Modified either, there is no time to report.
    // get_lastmodified() answers -1 in that case, and handing that back would
    // date a directory that only exists as a key prefix to one second before
    // the epoch instead of defaulting it.
    //
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_mtime(empty, true).tv_nsec);
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_ctime(empty, true).tv_nsec);
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_atime(empty, true).tv_nsec);
}

//
// A malformed Last-Modified header is reported as -1 rather than as whatever
// time the partially parsed fields happen to describe, so the overcheck
// fallback in get_mtime() and friends omits the time instead of inventing one.
//
static void test_unparsable_lastmodified()
{
    ASSERT_EQUALS(static_cast<time_t>(1580702706), get_lastmodified("Mon, 03 Feb 2020 04:05:06 GMT"));
    ASSERT_EQUALS(static_cast<time_t>(-1), get_lastmodified(static_cast<const char*>(nullptr)));
    ASSERT_EQUALS(static_cast<time_t>(-1), get_lastmodified(""));
    ASSERT_EQUALS(static_cast<time_t>(-1), get_lastmodified("Mon, 03 Feb 2020 04:05:06 PST"));
    ASSERT_EQUALS(static_cast<time_t>(-1), get_lastmodified("Mon, 03 Feb 2020"));
    ASSERT_EQUALS(static_cast<time_t>(-1), get_lastmodified("not a date"));

    headers_t bad;
    bad["Last-Modified"] = "not a date";
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_mtime(bad, true).tv_nsec);
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_ctime(bad, true).tv_nsec);
    ASSERT_EQUALS(static_cast<long>(UTIME_OMIT), get_atime(bad, true).tv_nsec);
}

//
// valid_timespec() rejects only the UTIME_OMIT/UTIME_NOW markers; a negative
// number of seconds is an ordinary time.
//
static void test_valid_timespec()
{
    struct timespec negative = {-315619140, 0};
    ASSERT_TRUE(valid_timespec(negative));

    struct timespec epoch = {0, 0};
    ASSERT_TRUE(valid_timespec(epoch));

    struct timespec omit = {0, UTIME_OMIT};
    ASSERT_FALSE(valid_timespec(omit));

    struct timespec now = {0, UTIME_NOW};
    ASSERT_FALSE(valid_timespec(now));
}

static void assert_stat_timestamp(const struct stat& metadata, stat_time_type type, const struct timespec& expected)
{
    struct timespec actual = {};
    ASSERT_TRUE(&actual == set_stat_to_timespec(metadata, type, actual));
    ASSERT_EQUALS(expected.tv_sec, actual.tv_sec);
    ASSERT_EQUALS(expected.tv_nsec, actual.tv_nsec);
}

// Verify that converting file metadata to FileTimes and back preserves access,
// modification, and change times, including their nanosecond precision.
static void test_stat_timestamp_conversion()
{
    const struct timespec access_time = {-315619140, 1};
    const struct timespec modification_time = {0, 999999999};
    const struct timespec change_time = {1700000000, 123456789};
    struct stat metadata = {};

    set_timespec_to_stat(metadata, stat_time_type::ATIME, access_time);
    set_timespec_to_stat(metadata, stat_time_type::MTIME, modification_time);
    set_timespec_to_stat(metadata, stat_time_type::CTIME, change_time);

    assert_stat_timestamp(metadata, stat_time_type::ATIME, access_time);
    assert_stat_timestamp(metadata, stat_time_type::MTIME, modification_time);
    assert_stat_timestamp(metadata, stat_time_type::CTIME, change_time);

    FileTimes file_times;
    file_times.SetAll(metadata);
    ASSERT_EQUALS(0, compare_timespec(access_time, file_times.atime()));
    ASSERT_EQUALS(0, compare_timespec(modification_time, file_times.mtime()));
    ASSERT_EQUALS(0, compare_timespec(change_time, file_times.ctime()));

    struct stat restored_metadata = {};
    file_times.ReflectFileTimes(restored_metadata);
    assert_stat_timestamp(restored_metadata, stat_time_type::ATIME, access_time);
    assert_stat_timestamp(restored_metadata, stat_time_type::MTIME, modification_time);
    assert_stat_timestamp(restored_metadata, stat_time_type::CTIME, change_time);
}

//
// A path terminated by "/" names a "dir/" object.  "_$folder$" in such a
// path is a part of a name, and must not make the object a "dir_$folder$"
// one, which the metadata updates would replace.
//
static void test_derive_directory_type()
{
    headers_t meta;
    meta["x-amz-meta-mode"] = std::to_string(S_IFDIR | 0755);

    ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_NORMAL), static_cast<int>(derive_object_type("/dir/", meta)));
    ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_NORMAL), static_cast<int>(derive_object_type("/dir_$folder$x/", meta)));
    ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_NORMAL), static_cast<int>(derive_object_type("/dir_$folder$/sub/", meta)));
    ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_NOT_TERMINATE_SLASH), static_cast<int>(derive_object_type("/dir", meta)));
}

int main(int argc, const char *argv[])
{
    test_negative_times();
    test_missing_times();
    test_unparsable_lastmodified();
    test_valid_timespec();
    test_stat_timestamp_conversion();
    test_derive_directory_type();

    return 0;
}

/*
* Local variables:
* tab-width: 4
* c-basic-offset: 4
* End:
* vim600: expandtab sw=4 ts=4 fdm=marker
* vim<600: expandtab sw=4 ts=4
*/
