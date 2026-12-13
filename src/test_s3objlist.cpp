/*
 * s3fs - FUSE-based file system backed by Amazon S3
 *
 * Copyright(C) 2026 Andrew Gaul <andrew@gaul.org>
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

#include "s3objlist.h"
#include "test_util.h"

void test_hasname()
{
    S3ObjList list;

    ASSERT_TRUE(list.insert("file1"));
    ASSERT_TRUE(list.insert("sub", nullptr, true));

    // names are found with and without a terminating slash
    ASSERT_TRUE(list.HasName("file1"));
    ASSERT_TRUE(list.HasName("file1/"));
    ASSERT_TRUE(list.HasName("sub"));
    ASSERT_TRUE(list.HasName("sub/"));

    ASSERT_FALSE(list.HasName("missing"));
    ASSERT_FALSE(list.HasName("missing/"));
    ASSERT_FALSE(list.HasName("/"));
    ASSERT_FALSE(list.HasName(""));
}

void test_remove()
{
    S3ObjList list;

    // remove a file by the name with a terminating slash
    ASSERT_TRUE(list.insert("file1"));
    ASSERT_TRUE(list.Remove("file1/"));
    ASSERT_FALSE(list.HasName("file1"));

    // a directory is stored under both "sub/" and the normalized name
    // "sub", and removing it must erase both
    ASSERT_TRUE(list.insert("sub", nullptr, true));
    ASSERT_TRUE(list.Remove("sub/"));
    ASSERT_FALSE(list.HasName("sub"));
    ASSERT_FALSE(list.HasName("sub/"));

    ASSERT_FALSE(list.Remove(""));
    ASSERT_TRUE(list.IsEmpty());
}

static objtype_t get_listed_type(const S3ObjList& list, const char* name)
{
    s3obj_type_map_t objmap;
    ASSERT_TRUE(list.GetNameMap(objmap));
    auto iter = objmap.find(name);
    ASSERT_TRUE(iter != objmap.end());
    return iter->second;
}

static void assert_listed_names(const S3ObjList& list, const s3obj_list_t& expected)
{
    s3obj_list_t names;
    ASSERT_TRUE(list.GetNameList(names));
    ASSERT_EQUALS(expected.size(), names.size());
    for(size_t i = 0; i < expected.size(); ++i){
        ASSERT_STREQUALS(expected[i].c_str(), names[i].c_str());
    }
}

//
// A "dir/" key in <Contents> is the directory object that s3fs itself creates.
//
void test_dir_slash_object()
{
    S3ObjList list;
    ASSERT_TRUE(list.insert("dir/"));

    ASSERT_TRUE(list.IsDir("dir/"));
    ASSERT_STREQUALS("dir/", list.GetOrgName("dir/").c_str());
    ASSERT_STREQUALS("dir/", list.GetNormalizedName("dir/").c_str());
    ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_NORMAL), static_cast<int>(get_listed_type(list, "dir")));
    assert_listed_names(list, {"dir"});
}

//
// A "dir" key in <Contents> carries no evidence of being a directory: only
// its headers can tell, so the listing leaves its type unknown for the HEAD
// request to decide.
//
void test_dir_no_slash_object()
{
    S3ObjList list;
    ASSERT_TRUE(list.insert("dir"));

    ASSERT_FALSE(list.IsDir("dir"));
    ASSERT_STREQUALS("dir", list.GetOrgName("dir").c_str());
    ASSERT_EQUALS(static_cast<int>(objtype_t::UNKNOWN), static_cast<int>(get_listed_type(list, "dir")));
    assert_listed_names(list, {"dir"});
}

//
// A <CommonPrefixes> element arrives without its trailing slash and with
// is_dir set.  It is a directory with no object of its own, which s3fs
// recognizes without compat_dir.
//
void test_dir_common_prefix()
{
    S3ObjList list;
    ASSERT_TRUE(list.insert("dir", nullptr, true));

    ASSERT_TRUE(list.IsDir("dir/"));
    ASSERT_STREQUALS("dir/", list.GetNormalizedName("dir").c_str());
    ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_NORMAL), static_cast<int>(get_listed_type(list, "dir")));

    // the alias "dir" is not listed a second time
    assert_listed_names(list, {"dir"});
    s3obj_list_t allnames;
    ASSERT_TRUE(list.GetNameList(allnames, false, false));
    ASSERT_EQUALS(static_cast<size_t>(2), allnames.size());
}

//
// A "dir_$folder$" key, created by older tools, is listed as the directory
// "dir" and remembers its original key so that later updates can address it.
//
void test_dir_folder_suffix_object()
{
    S3ObjList list;
    ASSERT_TRUE(list.insert("dir_$folder$"));

    ASSERT_TRUE(list.IsDir("dir/"));
    ASSERT_TRUE(list.IsDir("dir_$folder$"));
    ASSERT_STREQUALS("dir_$folder$", list.GetOrgName("dir/").c_str());
    ASSERT_STREQUALS("dir/", list.GetNormalizedName("dir_$folder$").c_str());
    ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_FOLDER_SUFFIX), static_cast<int>(get_listed_type(list, "dir")));
    assert_listed_names(list, {"dir"});
}

//
// ListObjects returns keys in byte order, so "dir" precedes "dir/" and
// "dir/" precedes "dir_$folder$".  Each pair must collapse into a single
// directory entry.
//
void test_dir_variants_merge()
{
    {
        S3ObjList list;
        ASSERT_TRUE(list.insert("dir", "etag-file"));
        ASSERT_TRUE(list.insert("dir/", "etag-dir"));

        ASSERT_TRUE(list.IsDir("dir/"));
        ASSERT_STREQUALS("etag-dir", list.GetETag("dir/").c_str());
        ASSERT_EQUALS(static_cast<int>(objtype_t::DIR_NORMAL), static_cast<int>(get_listed_type(list, "dir")));
        assert_listed_names(list, {"dir"});
    }
    {
        // a later "dir" key does not shadow an existing "dir/" directory
        S3ObjList list;
        ASSERT_TRUE(list.insert("dir/", "etag-dir"));
        ASSERT_TRUE(list.insert("dir", "etag-file"));

        ASSERT_TRUE(list.IsDir("dir/"));
        ASSERT_STREQUALS("dir/", list.GetNormalizedName("dir").c_str());
        ASSERT_STREQUALS("etag-dir", list.GetETag("dir/").c_str());
        assert_listed_names(list, {"dir"});
    }
    {
        S3ObjList list;
        ASSERT_TRUE(list.insert("dir/"));
        ASSERT_TRUE(list.insert("dir_$folder$"));

        ASSERT_TRUE(list.IsDir("dir/"));
        assert_listed_names(list, {"dir"});
    }
    {
        // a common prefix for a directory that also has a "dir_$folder$" key
        S3ObjList list;
        ASSERT_TRUE(list.insert("dir", nullptr, true));
        ASSERT_TRUE(list.insert("dir_$folder$"));

        ASSERT_TRUE(list.IsDir("dir/"));
        assert_listed_names(list, {"dir"});
    }
}

//
// A key such as "a/b/c" implies the directories "a" and "a/b" even when no
// object exists for them.  Rename relies on this to move such directories.
//
void test_make_hierarchized_list()
{
    {
        s3obj_list_t names = {"a/b/c", "d"};
        ASSERT_TRUE(S3ObjList::MakeHierarchizedList(names, false));
        s3obj_list_t expected = {"a/b/c", "d", "a", "a/b"};
        ASSERT_EQUALS(expected.size(), names.size());
        for(size_t i = 0; i < expected.size(); ++i){
            ASSERT_STREQUALS(expected[i].c_str(), names[i].c_str());
        }
    }
    {
        s3obj_list_t names = {"a/b/c"};
        ASSERT_TRUE(S3ObjList::MakeHierarchizedList(names, true));
        s3obj_list_t expected = {"a/b/c", "a/", "a/b/"};
        ASSERT_EQUALS(expected.size(), names.size());
        for(size_t i = 0; i < expected.size(); ++i){
            ASSERT_STREQUALS(expected[i].c_str(), names[i].c_str());
        }
    }
    {
        // a directory that has its own object is not added again
        s3obj_list_t names = {"a/", "a/b"};
        ASSERT_TRUE(S3ObjList::MakeHierarchizedList(names, false));
        ASSERT_EQUALS(static_cast<size_t>(2), names.size());
    }
}

//
// ListObjects returns a "dir_$folder$" key and then the <CommonPrefixes>
// element "dir" for the same directory.  The prefix replaces the entry, so
// the key's ETag, size and LastModified must not survive: readdir checks the
// "dir/" stat cache against the ETag, and a stale one evicts the directory.
//
void test_update_clears_stale_values()
{
    S3ObjList list;
    ASSERT_TRUE(list.insert("dir_$folder$", "etag-folder", false, 0, "2026-01-01T00:00:00.000Z"));
    ASSERT_STREQUALS("etag-folder", list.GetETag("dir/").c_str());

    ASSERT_TRUE(list.insert("dir", nullptr, true));
    ASSERT_TRUE(list.IsDir("dir/"));
    ASSERT_STREQUALS("", list.GetETag("dir/").c_str());
    ASSERT_STREQUALS("", list.GetLastModified("dir/").c_str());
    ASSERT_EQUALS(static_cast<off_t>(-1), list.GetSize("dir/"));
}

int main(int argc, const char *argv[])
{
    test_hasname();
    test_remove();
    test_dir_slash_object();
    test_dir_no_slash_object();
    test_dir_common_prefix();
    test_dir_folder_suffix_object();
    test_dir_variants_merge();
    test_make_hierarchized_list();
    test_update_clears_stale_values();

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
