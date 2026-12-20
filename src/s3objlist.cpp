/*
 * s3fs - FUSE-based file system backed by Amazon S3
 *
 * Copyright(C) 2007 Takeshi Nakatani <ggtakec.com>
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

#include <cstring>
#include <string>
#include <algorithm>

#include "s3objlist.h"

//-------------------------------------------------------------------
// Class S3ObjList
//-------------------------------------------------------------------
// New class S3ObjList is base on old s3_object struct.
// This class is for S3 compatible clients.
//
// If name is terminated by "/", it is forced dir type.
// If name is terminated by "_$folder$", it is forced dir type.
// If is_dir is true, the name ends with "/", or the name ends with "_$folder$",
// it will be determined to be a directory.
// If it is determined to be a directory, the type is set from the evidence in
// the name: "_$folder$" gives objtype_t::DIR_FOLDER_SUFFIX, everything else
// gives objtype_t::DIR_NORMAL. If it is not a directory(file, symbolic link),
// type will be set to objtype_t::UNKNOWN.
//
bool S3ObjList::insert(const char* name, const char* etag, bool is_dir, off_t size, const char* last_modified)
{
    if(!name || '\0' == name[0]){
        return false;
    }

    std::string newname;
    std::string orgname = name;
    objtype_t   type    = objtype_t::UNKNOWN;

    // Normalization
    std::string::size_type pos = orgname.find("_$folder$");
    if(std::string::npos != pos){
        newname = orgname.substr(0, pos);
        type    = objtype_t::DIR_FOLDER_SUFFIX;
    }else{
        newname = orgname;
    }
    if('/' == *newname.rbegin()){
        if(!IS_DIR_OBJ(type)){
            type = objtype_t::DIR_NORMAL;
        }
    }else{
        if(is_dir || IS_DIR_OBJ(type)){
            newname += "/";
            if(!IS_DIR_OBJ(type)){
                // [NOTE]
                // A name without a slash and with is_dir=true comes from a
                // CommonPrefixes element, whose trailing slash was cut when
                // the name was extracted.  It carries no evidence of a
                // legacy "dir" object(a Contents key without a slash would),
                // so do not type it as DIR_NOT_TERMINATE_SLASH: readdir
                // forwards this type to the stat cache once a HEAD request
                // for "dir/" succeeds, and a wrong sub-type makes every
                // later metadata update replace the directory object(and
                // delete the "dir" key) instead of copying it.
                //
                type = objtype_t::DIR_NORMAL;
            }
        }
    }

    // Check derived name object.
    if(is_dir || IS_DIR_OBJ(type)){
        std::string chkname = newname.substr(0, newname.length() - 1);
        if(auto iter = objects.find(chkname); objects.cend() != iter){
            // found "dir" object --> remove it.
            objects.erase(iter);
        }
    }else{
        std::string chkname = newname + "/";
        if(objects.cend() != objects.find(chkname)){
            // found "dir/" object --> not add new object.
            // and add normalization
            return insert_normalized(orgname.c_str(), chkname.c_str(), type);
        }
    }

    // Add new object or update the information of the found same object.
    //
    // [NOTE]
    // An update replaces the entry with the object now being inserted, so
    // values that the new object lacks are cleared rather than kept.  For
    // example, the <CommonPrefixes> element "dir" replaces the entry made
    // from a "dir_$folder$" key: keeping that key's ETag would make readdir
    // check the "dir/" stat cache against an ETag of a different object,
    // and the mismatch evicts "dir" from the cached listing.
    //
    s3obj_entry& entry = objects.try_emplace(newname).first->second;
    entry.normalname.clear();
    entry.orgname       = orgname;
    entry.type          = type;
    entry.etag          = etag ? etag : "";
    entry.size          = (0 <= size) ? size : -1;
    entry.last_modified = last_modified ? last_modified : "";

    // add normalization
    return insert_normalized(orgname.c_str(), newname.c_str(), type);
}

bool S3ObjList::insert_normalized(const char* name, const char* normalized, objtype_t type)
{
    if(!name || '\0' == name[0] || !normalized || '\0' == normalized[0]){
        return false;
    }
    if(0 == strcmp(name, normalized)){
        return true;
    }

    s3obj_t::iterator iter;
    if(objects.cend() != (iter = objects.find(name))){
        // found name --> over write
        iter->second.orgname.clear();
        iter->second.etag.clear();
        iter->second.normalname = normalized;
        iter->second.type       = type;
    }else{
        // not found --> add new object
        s3obj_entry newobject;
        newobject.normalname = normalized;
        newobject.type       = type;
        objects[name]        = std::move(newobject);
    }
    return true;
}

const s3obj_entry* S3ObjList::GetS3Obj(const char* name) const
{
    s3obj_t::const_iterator iter;

    if(!name || '\0' == name[0]){
        return nullptr;
    }
    if(objects.cend() == (iter = objects.find(name))){
        return nullptr;
    }
    return &(iter->second);
}

std::string S3ObjList::GetOrgName(const char* name) const
{
    const s3obj_entry* ps3obj;

    if(!name || '\0' == name[0]){
        return "";
    }
    if(nullptr == (ps3obj = GetS3Obj(name))){
        return "";
    }
    return ps3obj->orgname;
}

std::string S3ObjList::GetNormalizedName(const char* name) const
{
    const s3obj_entry* ps3obj;

    if(!name || '\0' == name[0]){
        return "";
    }
    if(nullptr == (ps3obj = GetS3Obj(name))){
        return "";
    }
    if(ps3obj->normalname.empty()){
        return name;
    }
    return ps3obj->normalname;
}

std::string S3ObjList::GetETag(const char* name) const
{
    const s3obj_entry* ps3obj;

    if(!name || '\0' == name[0]){
        return "";
    }
    if(nullptr == (ps3obj = GetS3Obj(name))){
        return "";
    }
    return ps3obj->etag;
}

off_t S3ObjList::GetSize(const char* name) const
{
    const s3obj_entry* ps3obj;

    if(!name || '\0' == name[0]){
        return -1;
    }
    if(nullptr == (ps3obj = GetS3Obj(name))){
        return -1;
    }
    return ps3obj->size;
}

std::string S3ObjList::GetLastModified(const char* name) const
{
    const s3obj_entry* ps3obj;

    if(!name || '\0' == name[0]){
        return "";
    }
    if(nullptr == (ps3obj = GetS3Obj(name))){
        return "";
    }
    return ps3obj->last_modified;
}

bool S3ObjList::IsDir(const char* name) const
{
    const s3obj_entry* ps3obj;

    if(nullptr == (ps3obj = GetS3Obj(name))){
        return false;
    }
    return IS_DIR_OBJ(ps3obj->type);
}

std::optional<std::string> S3ObjList::GetLastName() const
{
    bool result = false;
    std::string lastname;
    for(const auto& [name, entry] : objects){
        if(!entry.orgname.empty()){
            if(lastname.compare(entry.orgname) < 0){
                lastname = entry.orgname;
                result = true;
            }
        }else{
            if(lastname.compare(entry.normalname) < 0){
                lastname = entry.normalname;
                result = true;
            }
        }
    }
    if(!result){
        return std::nullopt;
    }
    return lastname;
}

bool S3ObjList::RawGetNames(s3obj_list_t* plist, s3obj_type_map_t* pobjmap, bool OnlyNormalized, bool CutSlash) const
{
    if(!plist && !pobjmap){
        return false;
    }
    for(const auto& [path, entry] : objects){
        if(OnlyNormalized && !entry.normalname.empty()){
            continue;
        }
        std::string name = path;
        if(CutSlash && 1 < name.length() && '/' == *name.rbegin()){
            // only "/" std::string is skipped this.
            name.erase(name.length() - 1);
        }
        if(plist){
            plist->push_back(name);
        }
        if(pobjmap){
            (*pobjmap)[name] = entry.type;
        }
    }
    return true;
}

bool S3ObjList::GetNameList(s3obj_list_t& list, bool OnlyNormalized, bool CutSlash) const
{
    return RawGetNames(&list, nullptr, OnlyNormalized, CutSlash);
}

bool S3ObjList::GetNameMap(s3obj_type_map_t& objmap, bool OnlyNormalized, bool CutSlash) const
{
    return RawGetNames(nullptr, &objmap, OnlyNormalized, CutSlash);
}

bool S3ObjList::HasName(const std::string& strName) const
{
    if(strName.empty()){
        return false;
    }

    std::string strWitoutSlash;
    std::string strWithSlash;

    if('/' == strName.back()){
        strWitoutSlash = strName.substr(0, strName.size() - 1);
        strWithSlash   = strName;
    }else{
        strWitoutSlash = strName;
        strWithSlash   = strName + '/';
    }
    if(objects.end() != objects.find(strWitoutSlash) || objects.end() != objects.find(strWithSlash)){
        return true;
    }
    return false;
}

// [NOTE]
// strName for this method is called with the leaf name.
// (Do not call it with the "_$folder$" suffix attached.)
//
// Originally, S3ObjList holds the listbucket response as-is.
// Going forward, removing a specific leaf is currently only
// called by DirStatCache (RemoveChildInS3ObjListHasLock).
//
bool S3ObjList::Remove(const std::string& strName)
{
    if(strName.empty()){
        return false;
    }

    std::string strWitoutSlash;
    std::string strWithSlash;
    std::string strFolderSuffix;

    if('/' == strName.back()){
        strWitoutSlash = strName.substr(0, strName.size() - 1);
        strWithSlash   = strName;
    }else{
        strWitoutSlash = strName;
        strWithSlash   = strName + '/';
    }
    strFolderSuffix    = strWitoutSlash + "_$folder$";

    objects.erase(strWitoutSlash);
    objects.erase(strWithSlash);
    objects.erase(strFolderSuffix);
    common_prefixes.erase(std::remove(common_prefixes.begin(), common_prefixes.end(), strWitoutSlash), common_prefixes.end());
    common_prefixes.erase(std::remove(common_prefixes.begin(), common_prefixes.end(), strWithSlash), common_prefixes.end());

    // [NOTE]
    // Normally, names with the "_$folder$" suffix should not appear in common_prefixes.
    // However, if an object like "dir_$folder$/file" exists, "dir_$folder$" ends up in
    // common_prefixes. In this case, it is recognized as "dir" rather than a directory
    // named "dir_$folder$", so we attempt to delete "dir_$folder$" here to account for
    // this case.
    //
    common_prefixes.erase(std::remove(common_prefixes.begin(), common_prefixes.end(), strFolderSuffix), common_prefixes.end());

    return true;
}

void S3ObjList::Dump(const std::string& indent, std::ostringstream& oss) const
{
    std::string child_indent        = indent + "  ";
    std::string child_member_indent = child_indent + "  ";

    oss << indent << "S3ObjList::objects = {" << std::endl;
    for(const auto& [name, entry] : objects){
        oss << child_indent << "[" << name << "] = {" << std::endl;
        oss << child_member_indent << "normalname    = " << entry.normalname        << std::endl;
        oss << child_member_indent << "orgname       = " << entry.orgname           << std::endl;
        oss << child_member_indent << "etag          = " << entry.etag              << std::endl;
        oss << child_member_indent << "size          = " << entry.size              << std::endl;
        oss << child_member_indent << "last_modified = " << entry.last_modified     << std::endl;
        oss << child_member_indent << "type          = " << STR_OBJTYPE(entry.type) << std::endl;
        oss << child_indent << "}" << std::endl;
    }
    oss << indent << "}" << std::endl;

    std::string strtmp;
    for(auto citer = common_prefixes.cbegin(); common_prefixes.cend() != citer; ++citer){
        if(!strtmp.empty()){
            strtmp += ", ";
        }
        strtmp += *citer;
    }
    oss << indent << "S3ObjList::common_prefixes = {" << strtmp << "}" << std::endl;
}

using s3obj_h_t = std::map<std::string, bool>;

bool S3ObjList::MakeHierarchizedList(s3obj_list_t& list, bool haveSlash)
{
    s3obj_h_t h_map;

    for(auto liter = list.cbegin(); list.cend() != liter; ++liter){
        std::string strtmp = (*liter);
        if(1 < strtmp.length() && '/' == *strtmp.rbegin()){
            strtmp.erase(strtmp.length() - 1);
        }
        h_map[strtmp] = true;

        // check hierarchized directory
        for(std::string::size_type pos = strtmp.find_last_of('/'); std::string::npos != pos; pos = strtmp.find_last_of('/')){
            strtmp.erase(pos);
            if(strtmp.empty() || "/" == strtmp){
                break;
            }
            if(h_map.cend() == h_map.find(strtmp)){
                // not found
                h_map[strtmp] = false;
            }
        }
    }

    // check map and add lost hierarchized directory.
    for(const auto& [name, found] : h_map){
        if(false == found){
            // add hierarchized directory.
            std::string strtmp = name;
            if(haveSlash){
                strtmp += "/";
            }
            list.push_back(std::move(strtmp));
        }
    }
    return true;
}

/*
* Local variables:
* tab-width: 4
* c-basic-offset: 4
* End:
* vim600: expandtab sw=4 ts=4 fdm=marker
* vim<600: expandtab sw=4 ts=4
*/
