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

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "common.h"
#include "fdcache_entity.h"
#include "fdcache_fdinfo.h"
#include "fdcache_stat.h"
#include "fdcache_untreated.h"
#include "fdcache.h"
#include "string_util.h"
#include "s3fs_logger.h"
#include "s3fs_util.h"
#include "curl.h"
#include "curl_util.h"
#include "s3fs_cred.h"
#include "threadpoolman.h"
#include "s3fs_threadreqs.h"

//------------------------------------------------
// Symbols
//------------------------------------------------
static constexpr int MAX_MULTIPART_CNT         = 10'000; // S3 multipart max count

//------------------------------------------------
// FdEntity class variables
//------------------------------------------------
bool FdEntity::mixmultipart = true;
bool FdEntity::streamupload = false;

//------------------------------------------------
// FdEntity class methods
//------------------------------------------------
bool FdEntity::SetNoMixMultipart()
{
    bool old = mixmultipart;
    mixmultipart = false;
    return old;
}

bool FdEntity::SetStreamUpload(bool isstream)
{
    bool old = streamupload;
    streamupload = isstream;
    return old;
}

int FdEntity::FillFile(int fd, unsigned char byte, off_t size, off_t start)
{
    unsigned char bytes[1024 * 32];         // 32kb
    memset(bytes, byte, std::min(static_cast<off_t>(sizeof(bytes)), size));

    for(off_t total = 0, onewrote = 0; total < size; total += onewrote){
        if(-1 == (onewrote = pwrite(fd, bytes, std::min(static_cast<off_t>(sizeof(bytes)), size - total), start + total))){
            S3FS_PRN_ERR("pwrite failed. errno(%d)", errno);
            return -errno;
        }
    }
    return 0;
}

// [NOTE]
// Copies the data in the range [start, start + size) from srcfd to dstfd
// at the same offsets.  If srcfd ends before the range does, the rest is
// skipped(the caller prepares the destination so that it reads as zeros).
//
int FdEntity::CopyFdBytes(int srcfd, int dstfd, off_t start, off_t size)
{
    char bytes[1024 * 32];         // 32kb

    for(off_t total = 0, onread = 0; total < size; total += onread){
        if(-1 == (onread = pread(srcfd, bytes, std::min(static_cast<off_t>(sizeof(bytes)), size - total), start + total))){
            S3FS_PRN_ERR("pread failed. errno(%d)", errno);
            return -errno;
        }
        if(0 == onread){
            // reached the end of the source file
            break;
        }
        for(off_t wrote = 0, onwrote = 0; wrote < onread; wrote += onwrote){
            if(-1 == (onwrote = pwrite(dstfd, &bytes[wrote], static_cast<size_t>(onread - wrote), start + total + wrote))){
                S3FS_PRN_ERR("pwrite failed. errno(%d)", errno);
                return -errno;
            }
        }
    }
    return 0;
}

// [NOTE]
// If fd is wrong or something error is occurred, return 0.
// The ino_t is allowed zero, but inode 0 is not realistic.
// So this method returns 0 on error assuming the correct
// inode is never 0.
// The caller must have exclusive control.
//
ino_t FdEntity::GetInode(int fd)
{
    if(-1 == fd){
        S3FS_PRN_ERR("file descriptor is wrong.");
        return 0;
    }

    struct stat st;
    if(0 != fstat(fd, &st)){
        S3FS_PRN_ERR("could not get stat for physical file descriptor(%d) by errno(%d).", fd, errno);
        return 0;
    }
    return st.st_ino;
}

//------------------------------------------------
// FdEntity methods
//------------------------------------------------
FdEntity::FdEntity(const char* tpath, const char* cpath) :
    path(SAFESTRPTR(tpath)),
    physical_fd(-1), inode(0), size_orgmeta(0),
    cachepath(SAFESTRPTR(cpath)), pending_status(pending_status_t::NO_UPDATE_PENDING),
    ro_path(SAFESTRPTR(tpath))
{
}

FdEntity::~FdEntity()
{
    Clear();
}

void FdEntity::Clear()
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    pseudo_fd_map.clear();

    if(-1 != physical_fd){
        if(!cachepath.empty()){
            // [NOTE]
            // Compare the inode of the existing cache file with the inode of
            // the cache file output by this object, and if they are the same,
            // serialize the pagelist.
            //
            ino_t cur_inode = GetInode();
            if(0 != cur_inode && cur_inode == inode){
                CacheFileStat cfstat(path.c_str());
                if(!pagelist.Serialize(cfstat, inode)){
                    S3FS_PRN_WARN("failed to save cache stat file(%s).", path.c_str());
                }
            }
        }
        pfile.reset();
        physical_fd = -1;
        inode       = 0;

        if(!mirrorpath.empty()){
            if(-1 == unlink(mirrorpath.c_str())){
                S3FS_PRN_WARN("failed to remove mirror cache file(%s) by errno(%d).", mirrorpath.c_str(), errno);
            }
            mirrorpath.clear();
        }
    }
    pagelist.Init(0, false, false);
    path      = "";
    cachepath = "";

    // set backup(read only) variable
    const std::lock_guard<std::mutex> ro_lock(ro_path_lock);
    ro_path   = path;

    timestamps.Clear();
}

// [NOTE]
// This method returns the inode of the file in cachepath.
// The return value is the same as the class method GetInode().
// The caller must have exclusive control.
//
ino_t FdEntity::GetInode() const
{
    if(cachepath.empty()){
        S3FS_PRN_INFO("cache file path is empty, then return inode as 0.");
        return 0;
    }

    struct stat st;
    if(0 != lstat(cachepath.c_str(), &st)){
        S3FS_PRN_INFO("could not get stat for file(%s) by errno(%d).", cachepath.c_str(), errno);
        return 0;
    }
    return st.st_ino;
}

void FdEntity::Close(int fd)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);

    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d]", path.c_str(), fd, physical_fd);

    // search pseudo fd and close it.
    if(auto iter = pseudo_fd_map.find(fd); pseudo_fd_map.cend() != iter){
        pseudo_fd_map.erase(iter);
    }else{
        S3FS_PRN_WARN("Not found pseudo_fd(%d) in entity object(%s)", fd, path.c_str());
    }

    // check pseudo fd count
    if(-1 != physical_fd && 0 == GetOpenCountHasLock()){
        const std::lock_guard<std::mutex> data_lock(fdent_data_lock);
        if(!cachepath.empty()){
            // [NOTE]
            // Compare the inode of the existing cache file with the inode of
            // the cache file output by this object, and if they are the same,
            // serialize the pagelist.
            //
            ino_t cur_inode = GetInode();
            if(0 != cur_inode && cur_inode == inode){
                CacheFileStat cfstat(path.c_str());
                if(!pagelist.Serialize(cfstat, inode)){
                    S3FS_PRN_WARN("failed to save cache stat file(%s).", path.c_str());
                }
            }
        }
        pfile.reset();
        physical_fd = -1;
        inode       = 0;

        if(!mirrorpath.empty()){
            if(-1 == unlink(mirrorpath.c_str())){
                S3FS_PRN_WARN("failed to remove mirror cache file(%s) by errno(%d).", mirrorpath.c_str(), errno);
            }
            mirrorpath.clear();
        }
    }
}

int FdEntity::DupWithLock(int fd)
{
    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d][pseudo fd count=%zu]", path.c_str(), fd, physical_fd, pseudo_fd_map.size());

    if(-1 == physical_fd){
        return -1;
    }
    auto iter = pseudo_fd_map.find(fd);
    if(pseudo_fd_map.cend() == iter){
        S3FS_PRN_ERR("Not found pseudo_fd(%d) in entity object(%s) for physical_fd(%d)", fd, path.c_str(), physical_fd);
        return -1;
    }
    const PseudoFdInfo* org_pseudoinfo = iter->second.get();
    auto ppseudoinfo = std::make_unique<PseudoFdInfo>(physical_fd, (org_pseudoinfo ? org_pseudoinfo->GetFlags() : 0));
    int             pseudo_fd      = ppseudoinfo->GetPseudoFd();
    pseudo_fd_map.try_emplace(pseudo_fd, std::move(ppseudoinfo));

    return pseudo_fd;
}

int FdEntity::OpenPseudoFd(int flags)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);

    S3FS_PRN_DBG("[path=%s][physical_fd=%d][pseudo fd count=%zu]", path.c_str(), physical_fd, pseudo_fd_map.size());

    if(-1 == physical_fd){
        return -1;
    }
    auto ppseudoinfo = std::make_unique<PseudoFdInfo>(physical_fd, flags);
    int             pseudo_fd   = ppseudoinfo->GetPseudoFd();
    pseudo_fd_map.try_emplace(pseudo_fd, std::move(ppseudoinfo));

    return pseudo_fd;
}

int FdEntity::GetOpenCountHasLock() const
{
    return static_cast<int>(pseudo_fd_map.size());
}

bool FdEntity::HasWritableFd() const
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    return std::any_of(pseudo_fd_map.cbegin(), pseudo_fd_map.cend(), [](const auto& pseudo_fd){ return pseudo_fd.second->Writable(); });
}

//
// Open mirror file which is linked cache file.
//
int FdEntity::OpenMirrorFile()
{
    if(cachepath.empty()){
        S3FS_PRN_ERR("cache path is empty, why come here");
        return -EIO;
    }

    // make temporary directory
    std::string bupdir;
    if(!FdManager::MakeCachePath(nullptr, bupdir, true, true)){
        S3FS_PRN_ERR("could not make bup cache directory path or create it.");
        return -EIO;
    }

    // try to link mirror file
    std::random_device rd;
    while(true){
        char         szfile[NAME_MAX + 1];
        snprintf(szfile, sizeof(szfile), "%x.tmp", rd());
        szfile[NAME_MAX] = '\0';                            // for safety
        mirrorpath = bupdir + "/" + szfile;

        // link mirror file to cache file, not to the target of a symbolic link in its place(link() follows it on macOS)
        if(0 == linkat(AT_FDCWD, cachepath.c_str(), AT_FDCWD, mirrorpath.c_str(), 0)){
            break;
        }
        if(EEXIST != errno){
            S3FS_PRN_ERR("could not link mirror file(%s) to cache file(%s) by errno(%d).", mirrorpath.c_str(), cachepath.c_str(), errno);
            return -errno;
        }
    }

    // open mirror file
    int mirrorfd;
    if(-1 == (mirrorfd = open(mirrorpath.c_str(), O_RDWR | O_NOFOLLOW))){
        S3FS_PRN_ERR("could not open mirror file(%s) by errno(%d).", mirrorpath.c_str(), errno);
        return -errno;
    }
    return mirrorfd;
}

bool FdEntity::FindPseudoFdWithLock(int fd) const
{
    if(-1 == fd){
        return false;
    }
    if(pseudo_fd_map.cend() == pseudo_fd_map.find(fd)){
        return false;
    }
    return true;
}

PseudoFdInfo* FdEntity::CheckPseudoFdFlags(int fd, bool writable)
{
    if(-1 == fd){
        return nullptr;
    }
    auto iter = pseudo_fd_map.find(fd);
    if(pseudo_fd_map.cend() == iter || nullptr == iter->second){
        return nullptr;
    }
    if(writable){
        if(!iter->second->Writable()){
            return nullptr;
        }
    }else{
        if(!iter->second->Readable()){
            return nullptr;
        }
    }
    return iter->second.get();
}

bool FdEntity::IsUploading() const
{
    for(auto iter = pseudo_fd_map.cbegin(); iter != pseudo_fd_map.cend(); ++iter){
        const PseudoFdInfo* ppseudoinfo = iter->second.get();
        if(ppseudoinfo && ppseudoinfo->IsUploading()){
            return true;
        }
    }
    return false;
}

// [NOTE]
// If the open is successful, returns pseudo fd.
// If it fails, it returns an error code with a negative value.
//
// The ts_times argument is a variable for atime/mtime/ctime.
// If you want to disable each value, set the tv_nsec of the timespec
// member corresponding to atime/ctime/mtime to UTIME_OMIT. (In this
// case, the tv_sec member will be ignored.)
// This is the same as the behavior of utimens.
//
int FdEntity::Open(const headers_t* pmeta, off_t size, const FileTimes& ts_times, int flags)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    S3FS_PRN_DBG("[path=%s][physical_fd=%d][size=%lld][ctime=%s,atime=%s,mtime=%s][flags=0x%x]", path.c_str(), physical_fd, static_cast<long long>(size), str(ts_times.ctime()).c_str(), str(ts_times.atime()).c_str(), str(ts_times.mtime()).c_str(), flags);

    // [NOTE]
    // When the file size is incremental by truncating, it must be kept
    // as an untreated area, and this area is set to these variables.
    //
    off_t truncated_start = 0;
    off_t truncated_size  = 0;

    if(-1 != physical_fd){
        //
        // already open file
        //

        // check only file size(do not need to save cfs and time.
        if(0 <= size && pagelist.Size() != size){
            // [NOTE]
            // The threads of a stream upload read the temporary file, so wait
            // for them before shrinking it. The parts they uploaded can be
            // beyond the new size, so that upload is discarded below.
            //
            std::vector<PseudoFdInfo*> shrunk_uploads;
            if(FdEntity::streamupload && size < pagelist.Size()){
                for(const auto& [pseudo_fd, pseudo_obj] : pseudo_fd_map){
                    if(pseudo_obj->IsUploading()){
                        pseudo_obj->WaitAllThreadsExit();     // ignore the result, because the upload is discarded
                        shrunk_uploads.push_back(pseudo_obj.get());
                    }
                }
            }

            // truncate temporary file size
            if(-1 == ftruncate(physical_fd, size) || -1 == fsync(physical_fd)){
                S3FS_PRN_ERR("failed to truncate temporary file(physical_fd=%d) by errno(%d).", physical_fd, errno);
                return -errno;
            }
            // resize page list
            pagelist.Resize(size, false, true);           // Areas with increased size are modified

            for(auto* pseudo_obj : shrunk_uploads){
                AbortStreamUpload(pseudo_obj, path);      // abort upload and rebuild untreated list
            }
        }

        // set untreated area
        if(0 <= size && size_orgmeta < size){
            // set untreated area
            truncated_start = size_orgmeta;
            truncated_size  = size - size_orgmeta;
        }

        // set original headers and set size.
        off_t new_size = (0 <= size ? size : size_orgmeta);
        if(pmeta){
            orgmeta  = *pmeta;
            size_orgmeta = get_size(orgmeta);
        }
        size_orgmeta = std::min(new_size, size_orgmeta);

    }else{
        //
        // file is not opened yet
        //
        bool  need_save_csf = false;  // need to save(reset) cache stat file
        bool  is_truncate   = false;  // need to truncate
        int   result        = 0;

        std::unique_ptr<CacheFileStat> pcfstat;

        if(!cachepath.empty()){
            // [NOTE]
            // The cache file is opened, checked and removed without following
            // a symbolic link in its place, which could point outside the cache
            // directory.  Then opening it fails.
            //
            struct stat st;
            if(lstat(cachepath.c_str(), &st) == 0){
                // check if the cache file stale
                if(!ts_times.IsOmitMTime() && 0 > compare_timespec(st, stat_time_type::MTIME, ts_times.mtime())){
                    S3FS_PRN_DBG("cache file stale, removing: %s", cachepath.c_str());
                    if(unlink(cachepath.c_str()) != 0){
                        return (0 == errno ? -EIO : -errno);
                    }
                }
            }

            // open cache and cache stat file, load page info.
            pcfstat = std::make_unique<CacheFileStat>(path.c_str());

            // try to open cache file
            if( -1 != (physical_fd = open(cachepath.c_str(), O_RDWR | O_NOFOLLOW)) &&
                0 != (inode = FdEntity::GetInode(physical_fd))        &&
                pagelist.Deserialize(*pcfstat, inode))
            {
                // succeed to open cache file and to load stats data
                st = {};
                if(-1 == fstat(physical_fd, &st)){
                    S3FS_PRN_ERR("fstat is failed. errno(%d)", errno);
                    const int save_errno = errno;
                    close(physical_fd);
                    physical_fd = -1;
                    inode       = 0;
                    return (0 == save_errno ? -EIO : -save_errno);
                }
                // check size, st_size, loading stat file
                if(-1 == size){
                    if(st.st_size != pagelist.Size()){
                        pagelist.Resize(st.st_size, false, true); // Areas with increased size are modified
                        need_save_csf = true;                     // need to update page info
                    }
                    size = st.st_size;
                }else{
                    // First if the current cache file size and pagelist do not match, fix pagelist.
                    if(st.st_size != pagelist.Size()){
                        pagelist.Resize(st.st_size, false, true); // Areas with increased size are modified
                        need_save_csf = true;                     // need to update page info
                    }
                    if(size != pagelist.Size()){
                        pagelist.Resize(size, false, true);       // Areas with increased size are modified
                        need_save_csf = true;                     // need to update page info
                    }
                    if(size != st.st_size){
                        is_truncate = true;
                    }
                }

            }else{
                if(-1 != physical_fd){
                    close(physical_fd);
                }
                inode = 0;

                // could not open cache file or could not load stats data, so initialize it.
                if(-1 == (physical_fd = open(cachepath.c_str(), O_CREAT|O_RDWR|O_TRUNC|O_NOFOLLOW, 0600))){
                    int open_errno = errno;
                    S3FS_PRN_ERR("failed to open file(%s). errno(%d)", cachepath.c_str(), open_errno);

                    // remove cache stat file if it is existed
                    if(0 != (result = CacheFileStat::DeleteCacheFileStat(path.c_str()))){
                        if(-ENOENT != result){
                            S3FS_PRN_WARN("failed to delete current cache stat file(%s) by errno(%d), but continue...", path.c_str(), result);
                        }
                    }
                    return -open_errno;
                }
                need_save_csf = true;       // need to update page info
                inode         = FdEntity::GetInode(physical_fd);
                if(-1 == size){
                    size = 0;
                    pagelist.Init(0, false, false);
                }else{
                    // [NOTE]
                    // The modify flag must not be set when opening a file,
                    // if the ts_times parameter(mtime) is specified(tv_nsec != UTIME_OMIT)
                    // and the cache file does not exist.
                    // If mtime is specified for the file and the cache file
                    // mtime is older than it, the cache file is removed and
                    // the processing comes here.
                    //
                    pagelist.Resize(size, false, ts_times.IsOmitMTime());
                    is_truncate = true;
                }
            }

            // open mirror file
            int mirrorfd;
            if(0 >= (mirrorfd = OpenMirrorFile())){
                S3FS_PRN_ERR("failed to open mirror file linked cache file(%s).", cachepath.c_str());
                close(physical_fd);
                physical_fd = -1;
                return (0 == mirrorfd ? -EIO : mirrorfd);
            }
            // switch fd
            close(physical_fd);
            physical_fd = mirrorfd;

            // make file pointer(for being same tmpfile)
            if(nullptr == (pfile = {fdopen(physical_fd, "wb"), &s3fs_fclose})){
                int saved_errno = errno;
                S3FS_PRN_ERR("failed to get fileno(%s). errno(%d)", cachepath.c_str(), errno);
                close(physical_fd);
                errno = saved_errno;
                physical_fd = -1;
                inode       = 0;
                return (0 == errno ? -EIO : -errno);
            }

        }else{
            // not using cache
            inode = 0;

            // open temporary file
            auto tmpfile = FdManager::MakeTempFile();
            if(nullptr == tmpfile || -1 ==(physical_fd = fileno(tmpfile.get()))){
                S3FS_PRN_ERR("failed to open temporary file by errno(%d)", errno);
                return (0 == errno ? -EIO : -errno);
            }
            pfile = std::move(tmpfile);
            if(-1 == size){
                size = 0;
                pagelist.Init(0, false, false);
            }else{
                // [NOTE]
                // The modify flag must not be set when opening a file,
                // if the ts_times parameter(mtime) is specified(tv_nsec != UTIME_OMIT)
                // and the cache file does not exist.
                // If mtime is specified for the file and the cache file
                // mtime is older than it, the cache file is removed and
                // the processing comes here.
                //
                pagelist.Resize(size, false, ts_times.IsOmitMTime());
                is_truncate = true;
            }
        }

        // truncate cache(tmp) file
        if(is_truncate){
            if(0 != ftruncate(physical_fd, size) || 0 != fsync(physical_fd)){
                int save_errno = errno;
                S3FS_PRN_ERR("ftruncate(%s) or fsync returned err(%d)", cachepath.c_str(), save_errno);
                pfile.reset();
                physical_fd = -1;
                inode       = 0;
                return (0 == save_errno ? -EIO : -save_errno);
            }
        }

        // reset cache stat file
        if(need_save_csf && pcfstat.get()){
            if(!pagelist.Serialize(*pcfstat, inode)){
                S3FS_PRN_WARN("failed to save cache stat file(%s), but continue...", path.c_str());
            }
        }

        // set original headers and size in it.
        if(pmeta){
            orgmeta      = *pmeta;
            size_orgmeta = get_size(orgmeta);
        }else{
            orgmeta.clear();
            size_orgmeta = 0;
        }

        // set untreated area
        if(0 <= size && size_orgmeta < size){
            truncated_start = size_orgmeta;
            truncated_size  = size - size_orgmeta;
        }

        // set file timespecs(to internal varibales,  cache file and original header)
        if(0 != (result = SetFileTimesHasLock(ts_times))){
            S3FS_PRN_ERR("failed to set file timespecs by result(%d)", result);
            pfile.reset();
            physical_fd = -1;
            inode       = 0;
            return result;
        }
    }

    // create new pseudo fd, and set it to map
    auto ppseudoinfo = std::make_unique<PseudoFdInfo>(physical_fd, flags);
    int             pseudo_fd   = ppseudoinfo->GetPseudoFd();
    pseudo_fd_map.try_emplace(pseudo_fd, std::move(ppseudoinfo));

    // if there is untreated area, set it to pseudo object.
    if(0 < truncated_size){
        if(!AddUntreated(truncated_start, truncated_size)){
            pseudo_fd_map.erase(pseudo_fd);
            pfile.reset();
        }
    }

    return pseudo_fd;
}

// [NOTE]
// This method is called for only nocopyapi functions.
// So we do not check disk space for this option mode, if there is not enough
// disk space this method will be failed.
//
int FdEntity::LoadAll(int fd, off_t* size, bool force_load)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);

    S3FS_PRN_INFO3("[path=%s][pseudo_fd=%d][physical_fd=%d]", path.c_str(), fd, physical_fd);

    if(-1 == physical_fd || !FindPseudoFdWithLock(fd)){
        S3FS_PRN_ERR("pseudo_fd(%d) and physical_fd(%d) for path(%s) is not opened yet", fd, physical_fd, path.c_str());
        return -EBADF;
    }

    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    if(force_load){
        if(!SetAllStatusUnloaded()){
            return -EIO;
        }
    }
    //
    // TODO: possibly do background for delay loading
    //
    int result;
    if(0 != (result = Load(/*start=*/ 0, /*size=*/ 0))){
        S3FS_PRN_ERR("could not download, result(%d)", result);
        return result;
    }
    if(size){
        *size = pagelist.Size();
    }
    return 0;
}

//
// Rename file path.
//
// This method sets the FdManager::fent map registration key to fentmapkey.
//
// [NOTE]
// This method changes the file path of FdEntity.
// Old file is deleted after linking to the new file path, and this works
// without problem because the file descriptor is not affected even if the
// cache file is open.
// The mirror file descriptor is also the same. The mirror file path does
// not need to be changed and will remain as it is.
//
bool FdEntity::RenamePath(const std::string& newpath, std::string& fentmapkey)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    if(!cachepath.empty()){
        // has cache path

        // make new cache path
        std::string newcachepath;
        if(!FdManager::MakeCachePath(newpath.c_str(), newcachepath, true)){
          S3FS_PRN_ERR("failed to make cache path for object(%s).", newpath.c_str());
          return false;
        }

        // rename cache file
        if(-1 == rename(cachepath.c_str(), newcachepath.c_str())){
          S3FS_PRN_ERR("failed to rename old cache path(%s) to new cache path(%s) by errno(%d).", cachepath.c_str(), newcachepath.c_str(), errno);
          return false;
        }

        // link and unlink cache file stat
        if(!CacheFileStat::RenameCacheFileStat(path.c_str(), newpath.c_str())){
          S3FS_PRN_ERR("failed to rename cache file stat(%s to %s).", path.c_str(), newpath.c_str());
          return false;
        }
        fentmapkey = newpath;
        cachepath  = newcachepath;

    }else{
        // does not have cache path
        fentmapkey.clear();
        FdManager::MakeRandomTempPath(newpath.c_str(), fentmapkey);
    }
    // set new path
    path = newpath;

    // set backup(read only) variable
    const std::lock_guard<std::mutex> ro_lock(ro_path_lock);
    ro_path = path;

    return true;
}

bool FdEntity::IsModified() const
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);
    return pagelist.IsModified();
}

bool FdEntity::GetStatsHasLock(struct stat& st) const
{
    if(-1 == physical_fd){
        return false;
    }

    st = {};
    if(-1 == fstat(physical_fd, &st)){
        S3FS_PRN_ERR("fstat failed. errno(%d)", errno);
        return false;
    }

    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);
    timestamps.ReflectFileTimes(st);

    return true;
}

int FdEntity::SetCtimeHasLock(struct timespec time)
{
    S3FS_PRN_DBG("[path=%s][physical_fd=%d][time=%s]", path.c_str(), physical_fd, str(time).c_str());

    if(!valid_timespec(time)){
        return 0;
    }
    timestamps.SetCTime(time);
    orgmeta["x-amz-meta-ctime"] = str(time);
    return 0;
}

int FdEntity::SetAtimeHasLock(struct timespec time)
{
    S3FS_PRN_DBG("[path=%s][physical_fd=%d][time=%s]", path.c_str(), physical_fd, str(time).c_str());

    if(!valid_timespec(time)){
        return 0;
    }
    timestamps.SetATime(time);
    orgmeta["x-amz-meta-atime"] = str(time);
    return 0;
}

int FdEntity::SetMtimeHasLock(struct timespec time)
{
    S3FS_PRN_DBG("[path=%s][physical_fd=%d][time=%s]", path.c_str(), physical_fd, str(time).c_str());

    if(!valid_timespec(time)){
        return 0;
    }
    timestamps.SetMTime(time);
    orgmeta["x-amz-meta-mtime"] = str(time);
    return 0;
}

// [NOTE]
// This method updates timespecs(atime/mtime) and original meta heders
//
int FdEntity::SetFileTimesHasLock(const FileTimes& ts_times)
{
    S3FS_PRN_INFO3("[path=%s][physical_fd=%d][ctime=%s,atime=%s,mtime=%s]", path.c_str(), physical_fd, str(ts_times.ctime()).c_str(), str(ts_times.atime()).c_str(), str(ts_times.mtime()).c_str());

    // Set all timespecs without OMIT type
    timestamps.SetAll(ts_times);

    // Set timespecs(mtime/atime) to cache file
    if(!timestamps.IsOmitATime() || !timestamps.IsOmitMTime()){
        struct timespec ts[2];
        ts[0] = timestamps.atime();
        ts[1] = timestamps.mtime();

        if(-1 != physical_fd){
            if(-1 == futimens(physical_fd, ts)){
                S3FS_PRN_ERR("futimens failed. errno(%d)", errno);
                return -errno;
            }
        }else{
            if(-1 == utimensat(AT_FDCWD, cachepath.c_str(), ts, 0)){
                S3FS_PRN_ERR("utimensat failed. errno(%d)", errno);
                return -errno;
            }
        }
    }

    // Set original meta headers / Set time to stat from original meta
    if(!timestamps.IsOmitATime()){
        orgmeta["x-amz-meta-atime"] = str(timestamps.atime());
    }else{
        struct timespec meta_atime = get_atime(orgmeta, false);
        if(0 != meta_atime.tv_sec && UTIME_OMIT != meta_atime.tv_nsec){
            timestamps.SetATime(meta_atime);
        }
    }
    if(!timestamps.IsOmitMTime()){
        orgmeta["x-amz-meta-mtime"] = str(timestamps.mtime());
    }else{
        struct timespec meta_mtime = get_mtime(orgmeta, false);
        if(0 != meta_mtime.tv_sec && UTIME_OMIT != meta_mtime.tv_nsec){
            timestamps.SetMTime(meta_mtime);
        }
    }
    if(!timestamps.IsOmitCTime()){
        orgmeta["x-amz-meta-ctime"] = str(timestamps.ctime());
    }else{
        struct timespec meta_ctime = get_ctime(orgmeta, false);
        if(0 != meta_ctime.tv_sec && UTIME_OMIT != meta_ctime.tv_nsec){
            timestamps.SetCTime(meta_ctime);
        }
    }

    return 0;
}

std::optional<off_t> FdEntity::GetSize() const
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    if(-1 == physical_fd){
        return std::nullopt;
    }

    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);
    return pagelist.Size();
}

std::optional<std::string> FdEntity::GetXattr() const
{
    const std::lock_guard<std::mutex> lock(fdent_lock);

    auto iter = orgmeta.find("x-amz-meta-xattr");
    if(iter == orgmeta.cend()){
        return std::nullopt;
    }
    return iter->second;
}

bool FdEntity::SetXattr(const std::string& xattr)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    orgmeta["x-amz-meta-xattr"] = xattr;
    return true;
}

bool FdEntity::SetModeHasLock(mode_t mode)
{
    orgmeta["x-amz-meta-mode"] = std::to_string(mode);
    return true;
}

bool FdEntity::SetUIdHasLock(uid_t uid)
{
    orgmeta["x-amz-meta-uid"] = std::to_string(uid);
    return true;
}

bool FdEntity::SetGIdHasLock(gid_t gid)
{
    orgmeta["x-amz-meta-gid"] = std::to_string(gid);
    return true;
}

bool FdEntity::SetContentType(const char* path)
{
    if(!path){
        return false;
    }
    const std::lock_guard<std::mutex> lock(fdent_lock);
    orgmeta["Content-Type"] = S3fsCurl::LookupMimeType(path);
    return true;
}

//
// Converts the internal meta header into a stat structure and returns it.
//
bool FdEntity::GetStatsFromMeta(struct stat& st) const
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    if(!convert_header_to_stat(path, orgmeta, st, false)){
        return false;
    }

    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);
    st.st_size = pagelist.Size();      // set current file size

    timestamps.ReflectFileTimes(st);

    return true;
}

bool FdEntity::SetAllStatus(bool is_loaded)
{
    S3FS_PRN_INFO3("[path=%s][physical_fd=%d][%s]", path.c_str(), physical_fd, is_loaded ? "loaded" : "unloaded");

    if(-1 == physical_fd){
        return false;
    }

    // get file size
    struct stat st{};
    if(-1 == fstat(physical_fd, &st)){
        S3FS_PRN_ERR("fstat is failed. errno(%d)", errno);
        return false;
    }
    // Reinit
    pagelist.Init(st.st_size, is_loaded, false);

    return true;
}

int FdEntity::Load(off_t start, off_t size, bool is_modified_flag)
{
    S3FS_PRN_DBG("[path=%s][physical_fd=%d][offset=%lld][size=%lld]", path.c_str(), physical_fd, static_cast<long long int>(start), static_cast<long long int>(size));

    if(-1 == physical_fd){
        return -EBADF;
    }

    int result = 0;

    // [NOTE]
    // A detached entity must not read from its path(see Detach): the object
    // there is the one which has been renamed over this file, so its bytes are
    // not this file's.  Whatever was not loaded before the rename is gone with
    // the object which held it, so fail instead of returning foreign data.
    //
    bool is_detached = IsDetached();

    // check loaded area & load
    fdpage_list_t unloaded_list;
    if(0 < pagelist.GetUnloadedPages(unloaded_list, start, size)){
        for(auto iter = unloaded_list.cbegin(); iter != unloaded_list.cend(); ++iter){
            if(0 != size && start + size <= iter->offset){
                // reached end
                break;
            }
            // check loading size
            off_t need_load_size = 0;
            if(iter->offset < size_orgmeta){
                // original file size(on S3) is smaller than request.
                need_load_size = (iter->next() <= size_orgmeta ? iter->bytes : (size_orgmeta - iter->offset));
            }

            if(0 < need_load_size && is_detached){
                S3FS_PRN_ERR("could not load the detached file(%s), because another object has been renamed over it.", path.c_str());
                result = -EIO;
                break;
            }

            // download
            if(S3fsCurl::GetMultipartSize() <= need_load_size && !nomultipart){
                // parallel request
                result = parallel_get_object_request(path, physical_fd, iter->offset, need_load_size);
            }else{
                // single request
                if(0 < need_load_size){
                    result = get_object_request(path, physical_fd, iter->offset, need_load_size);
                }else{
                    result = 0;
                }
          }
          if(0 != result){
              break;
          }
          // Set loaded flag
          pagelist.SetPageLoadedStatus(iter->offset, iter->bytes, (is_modified_flag ? PageList::page_status::LOAD_MODIFIED : PageList::page_status::LOADED));
        }
        PageList::FreeList(unloaded_list);
    }
    return result;
}

// [NOTE]
// At no disk space for caching object.
// This method is downloading by dividing an object of the specified range
// and uploading by multipart after finishing downloading it.
//
// [NOTICE]
// Need to lock before calling this method.
//
int FdEntity::NoCacheLoadAndPost(PseudoFdInfo* pseudo_obj, off_t start, off_t size)
{
    int result = 0;

    S3FS_PRN_INFO3("[path=%s][physical_fd=%d][offset=%lld][size=%lld]", path.c_str(), physical_fd, static_cast<long long int>(start), static_cast<long long int>(size));

    if(!pseudo_obj){
        S3FS_PRN_ERR("Pseudo object is nullptr.");
        return -EIO;
    }

    if(-1 == physical_fd){
        return -EBADF;
    }

    // [NOTE]
    // A detached entity must not use its path(see Detach): the cache files
    // there now belong to the object which has been renamed over this file,
    // and that object would also be downloaded into this file and uploaded
    // over.  The detached data can only be kept locally, so report that there
    // is no space left for it.
    //
    if(IsDetached()){
        S3FS_PRN_ERR("could not free the cache space of the detached file(%s), because another object has been renamed over it.", path.c_str());
        return -ENOSPC;
    }

    // [NOTE]
    // This method calling means that the cache file is never used no more.
    //
    if(!cachepath.empty()){
        // remove cache files(and cache stat file)
        FdManager::DeleteCacheFile(path.c_str());
        // cache file path does not use no more.
        cachepath.clear();
        mirrorpath.clear();
    }

    // Change entity key in manager mapping
    FdManager::get()->ChangeEntityToTempPath(get_shared_ptr(), path.c_str());

    // open temporary file
    int tmpfd;
    auto ptmpfp = FdManager::MakeTempFile();
    if(nullptr == ptmpfp || -1 == (tmpfd = fileno(ptmpfp.get()))){
        S3FS_PRN_ERR("failed to open temporary file by errno(%d)", errno);
        return (0 == errno ? -EIO : -errno);
    }

    // upload target area is [start, upload_end)
    off_t upload_end = (0 == size ? pagelist.Size() : std::min(start + size, pagelist.Size()));

    // [NOTE]
    // The parts of the multipart upload must be contiguous and in order, so
    // the area is uploaded in multipart size chunks regardless of the page
    // boundaries.  A chunk is uploaded directly from the cache file when all
    // of it is loaded, otherwise it is assembled in the temporary file from
    // the loaded areas of the cache file, downloads of the unloaded areas
    // and zeros beyond the original file size.
    //
    for(off_t chunk_start = start, chunk_size = 0; chunk_start < upload_end; chunk_start += chunk_size){
        chunk_size = std::min(upload_end - chunk_start, S3fsCurl::GetMultipartSize());

        // check rest size is over minimum part size
        //
        // [NOTE]
        // If the final part size is smaller than 5MB, it is not allowed by S3 API.
        // For this case, if the previous part of the final part is not over 5GB,
        // we incorporate the final part to the previous part. If the previous part
        // is over 5GB, we want to even out the last part and the previous part.
        //
        if((upload_end - chunk_start - chunk_size) < MIN_MULTIPART_SIZE){
            if(FIVE_GB < (upload_end - chunk_start)){
                chunk_size = (upload_end - chunk_start) / 2;
            }else{
                chunk_size = upload_end - chunk_start;
            }
        }

        int           upload_fd = physical_fd;
        fdpage_list_t unloaded_pages;
        if(0 < pagelist.GetUnloadedPages(unloaded_pages, chunk_start, chunk_size)){
            //
            // assemble the chunk in the temporary file
            //
            upload_fd = tmpfd;

            // [NOTE]
            // truncate the temporary file to zero and set length to the chunk
            // end: the file length is (chunk_start + chunk_size), but it does
            // not use any disk space and unwritten areas are read as zeros.
            //
            if(-1 == ftruncate(tmpfd, 0) || -1 == ftruncate(tmpfd, (chunk_start + chunk_size))){
                S3FS_PRN_ERR("failed to truncate temporary file(physical_fd=%d) by errno(%d).", tmpfd, errno);
                result = -errno;
                break;
            }

            off_t copy_pos = chunk_start;
            for(auto iter = unloaded_pages.cbegin(); iter != unloaded_pages.cend(); ++iter){
                // copy the loaded area in front of this unloaded area
                if(copy_pos < iter->offset){
                    if(0 != (result = FdEntity::CopyFdBytes(physical_fd, tmpfd, copy_pos, iter->offset - copy_pos))){
                        break;
                    }
                }
                // download the unloaded area up to the original file size
                // (the area beyond it remains zeros)
                if(iter->offset < size_orgmeta){
                    off_t download_size = std::min(iter->bytes, size_orgmeta - iter->offset);
                    if(0 != (result = get_object_request(path, tmpfd, iter->offset, download_size))){
                        S3FS_PRN_ERR("failed to get object(start=%lld, size=%lld) for file(physical_fd=%d).", static_cast<long long int>(iter->offset), static_cast<long long int>(download_size), tmpfd);
                        break;
                    }
                }
                copy_pos = iter->next();
            }
            if(0 == result && copy_pos < (chunk_start + chunk_size)){
                result = FdEntity::CopyFdBytes(physical_fd, tmpfd, copy_pos, chunk_start + chunk_size - copy_pos);
            }
            if(0 != result){
                break;
            }
        }

        // upload one chunk as one part
        if(0 != (result = NoCacheMultipartUploadRequest(pseudo_obj, upload_fd, chunk_start, chunk_size))){
            S3FS_PRN_ERR("failed to multipart upload(start=%lld, size=%lld) for file(physical_fd=%d).", static_cast<long long int>(chunk_start), static_cast<long long int>(chunk_size), upload_fd);
            break;
        }
    }

    if(0 == result && start < upload_end){
        // The uploaded area no longer needs its local data: mark it as loaded
        // and not modified("loaded" here means the multipart upload already
        // holds the data), and release its bytes from the cache file.
        pagelist.SetPageLoadedStatus(start, upload_end - start, PageList::page_status::LOADED);
        FreeUploadedRange(start, upload_end - start);
    }

    return result;
}

// [NOTE]
// If the request is successful, initialize upload_id.
// If tpath is specified, the multipart upload is started for tpath
// instead of the current path(when renaming).
//
int FdEntity::PreMultipartUploadRequest(PseudoFdInfo* pseudo_obj, const char* tpath)
{
    if(!pseudo_obj){
        S3FS_PRN_ERR("Internal error, pseudo fd object pointer is null.");
        return -EIO;
    }

    int result;
    if(0 != (result = pseudo_obj->PreMultipartUploadRequest((tpath ? tpath : path), orgmeta))){
        return result;
    }

    // Clear the dirty flag, because the meta data is updated.
    pending_status = pending_status_t::NO_UPDATE_PENDING;

    return 0;
}

// [NOTE]
// At no disk space for caching object.
// This method is starting multipart uploading.
//
int FdEntity::NoCachePreMultipartUploadRequest(PseudoFdInfo* pseudo_obj)
{
    if(!pseudo_obj){
        S3FS_PRN_ERR("Internal error, pseudo fd object pointer is null.");
        return -EIO;
    }

    // initialize multipart upload values
    pseudo_obj->ClearUploadInfo(true);

    int result;
    if(0 != (result = PreMultipartUploadRequest(pseudo_obj))){
        return result;
    }

    return 0;
}

// [NOTE]
// At no disk space for caching object.
// This method is uploading one part of multipart.
//
int FdEntity::NoCacheMultipartUploadRequest(PseudoFdInfo* pseudo_obj, int tgfd, off_t start, off_t size)
{
    if(-1 == tgfd || !pseudo_obj || !pseudo_obj->IsUploading()){
        S3FS_PRN_ERR("Need to initialize for multipart upload.");
        return -EIO;
    }

    // get upload id
    auto upload_id = pseudo_obj->GetUploadId();
    if(!upload_id){
        return -EIO;
    }

    // append new part and get it's etag string pointer
    etagpair* petag = nullptr;
    if(!pseudo_obj->AppendUploadPart(start, size, false, &petag)){
        return -EIO;
    }

    // request to thread
    int result;
    if(0 != (result = await_multipart_upload_part_request(path, tgfd, start, size, petag->part_num, *upload_id, petag, false, ""))){
        S3FS_PRN_ERR("Failed No Cache Multipart Upload Part Request by error(%d) [path=%s][upload_id=%s][fd=%d][start=%lld][size=%lld]", result, path.c_str(), upload_id->c_str(), tgfd, static_cast<long long int>(start), static_cast<long long int>(size));
        return result;
    }
    return 0;
}

// [NOTE]
// At no disk space for caching object.
// This method is finishing multipart uploading.
//
int FdEntity::NoCacheMultipartUploadComplete(PseudoFdInfo* pseudo_obj)
{
    // get upload id and etag list
    auto upload_id = pseudo_obj->GetUploadId();
    etaglist_t  parts;
    if(!upload_id || !pseudo_obj->GetEtaglist(parts)){
        return -EIO;
    }

    int result;
    if(0 != (result = complete_multipart_upload_request(path, *upload_id, parts))){
        S3FS_PRN_ERR("failed to complete multipart upload by errno(%d)", result);
        untreated_list.ClearAll();
        pseudo_obj->ClearUploadInfo(); // clear multipart upload info

        int result2;
        if(0 != (result2 = abort_multipart_upload_request(path, *upload_id))){
            S3FS_PRN_ERR("failed to abort multipart upload by errno(%d)", result2);
        }
        return result;
    }

    // clear multipart upload info
    untreated_list.ClearAll();
    pseudo_obj->ClearUploadInfo();

    return 0;
}

off_t FdEntity::BytesModified() const
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);
    return pagelist.BytesModified();
}

// [NOTE]
// There are conditions that allow you to perform multipart uploads.
//
// According to the AWS spec:
//  - 1 to 10,000 parts are allowed
//  - minimum size of parts is 5MB (except for the last part)
//
// For example, if you set the minimum part size to 5MB, you can upload
// a maximum (5 * 10,000)MB file.
// The part size can be changed in MB units, then the maximum file size
// that can be handled can be further increased.
// Files smaller than the minimum part size will not be multipart uploaded,
// but will be uploaded as single part(normally).
//
int FdEntity::RowFlushHasLock(int fd, const char* tpath, bool force_sync)
{
    S3FS_PRN_INFO3("[tpath=%s][path=%s][pseudo_fd=%d][physical_fd=%d]", SAFESTRPTR(tpath), path.c_str(), fd, physical_fd);

    if(-1 == physical_fd){
        return -EBADF;
    }

    // check pseudo fd and its flag
    const auto miter = pseudo_fd_map.find(fd);
    if(pseudo_fd_map.cend() == miter || nullptr == miter->second){
        return -EBADF;
    }
    if(!miter->second->Writable() && !(miter->second->GetFlags() & O_CREAT)){
        // If the entity is opened read-only, it will end normally without updating.
        return 0;
    }
    PseudoFdInfo* pseudo_obj = miter->second.get();

    // [NOTE]
    // A detached entity has no name in the file system any more(see Detach), so
    // uploading it to its own path would overwrite the object which was renamed
    // over it.  Discard the data instead, and abort an in-flight multipart
    // upload so that its parts are not stranded on the server.  An explicit
    // target path is still honoured, because then the caller chooses where the
    // data goes.
    //
    if(!tpath && IsDetached()){
        S3FS_PRN_INFO("do not upload the detached file(%s), because another object has been renamed over it.", path.c_str());

        if(pseudo_obj->IsUploading()){
            if(auto upload_id = pseudo_obj->GetUploadId()){
                int abort_result;
                if(0 != (abort_result = abort_multipart_upload_request(path, *upload_id))){
                    S3FS_PRN_ERR("failed to abort multipart upload for the detached file(%s) by errno(%d), but continue...", path.c_str(), abort_result);
                }
            }
        }
        pseudo_obj->ClearUploadInfo();
        untreated_list.ClearAll();
        pagelist.ClearAllModified();
        pending_status = pending_status_t::NO_UPDATE_PENDING;
        return 0;
    }

    int result;
    if(!force_sync && !pagelist.IsModified() && !IsDirtyMetadata()){
        // nothing to update.
        return 0;
    }
    if(S3fsLog::IsS3fsLogDbg()){
        pagelist.Dump();
    }

    if(nomultipart){
        // No multipart upload
        if(!force_sync && !pagelist.IsModified()){
            // for only push pending headers
            result = UploadPendingHasLock(-1);
        }else{
            result = RowFlushNoMultipart(pseudo_obj, tpath);
        }
    }else if(FdEntity::streamupload){
        // Stream multipart upload
        result = RowFlushStreamMultipart(pseudo_obj, tpath);
    }else if(FdEntity::mixmultipart){
        // Mix multipart upload
        result = RowFlushMixMultipart(pseudo_obj, tpath);
    }else{
        // Normal multipart upload
        result = RowFlushMultipart(pseudo_obj, tpath);
    }

    // [NOTE]
    // if something went wrong, so if you are using a cache file,
    // the cache file may not be correct. So delete cache files.
    //
    if(0 != result && !cachepath.empty()){
        FdManager::DeleteCacheFile(tpath);
    }

    // [NOTE]
    // Normally, when client finishes editing a file and gets the file attributes,
    // FUSE calls flush->release, and then getsattr.
    // In other words, we expect that getattr will not be called between flush->release.
    // However, because FUSE does not wait for the release process to be complete,
    // the case of flush->getattr->release occurs.
    // Therefore, we make sure to serialize the pagelist here.
    //
    if(0 == result && !cachepath.empty()){
        ino_t cur_inode = GetInode();
        if(0 != cur_inode && cur_inode == inode){
            CacheFileStat cfstat(path.c_str());
            if(!pagelist.Serialize(cfstat, inode)){
                S3FS_PRN_WARN("failed to save cache stat file(%s).", path.c_str());
            }
        }
    }

    return result;
}

//
// ([TODO] This is a temporary modification till S3fsMultiCurl is deprecated.)
//
int FdEntity::RowFlushNoMultipart(const PseudoFdInfo* pseudo_obj, const char* tpath)
{
    S3FS_PRN_INFO3("[tpath=%s][path=%s][pseudo_fd=%d][physical_fd=%d]", SAFESTRPTR(tpath), path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd);

    if(-1 == physical_fd || !pseudo_obj){
        return -EBADF;
    }

    if(pseudo_obj->IsUploading()){
        S3FS_PRN_ERR("Why uploading now, even though s3fs is No Multipart uploading mode.");
        return -EBADF;
    }

    // If there is no loading all of the area, loading all area.
    off_t restsize = pagelist.GetTotalUnloadedPageSize();
    if(0 < restsize){
        // check disk space
        if(!ReserveDiskSpace(restsize)){
            // not enough disk space
            S3FS_PRN_WARN("Not enough local storage to flush: [path=%s][pseudo_fd=%d][physical_fd=%d]", (tpath ? tpath : path.c_str()), pseudo_obj->GetPseudoFd(), physical_fd);
            return -ENOSPC;   // No space left on device
        }
    }
    FdManager::FreeReservedDiskSpace(restsize);

    // Always load all uninitialized area
    int result;
    if(0 != (result = Load(/*start=*/ 0, /*size=*/ 0))){
        S3FS_PRN_ERR("failed to upload all area(errno=%d)", result);
        return result;
    }

    // check size
    if(pagelist.Size() > MAX_MULTIPART_CNT * S3fsCurl::GetMultipartSize()){
        S3FS_PRN_ERR("Part count exceeds %d.  Increase multipart size and try again.", MAX_MULTIPART_CNT);
        return -EFBIG;
    }

    // backup upload file size
    struct stat st{};
    if(-1 == fstat(physical_fd, &st)){
        S3FS_PRN_ERR("fstat is failed by errno(%d), but continue...", errno);
    }

    // parameter for thread worker
    put_req_thparam thargs;
    thargs.path   = tpath ? tpath : path;
    thargs.meta   = orgmeta;            // copy
    thargs.fd     = physical_fd;
    thargs.ahbe   = true;
    thargs.result = 0;

    // make parameter for thread pool
    thpoolman_param  ppoolparam;
    ppoolparam.args  = &thargs;
    ppoolparam.psem  = nullptr;         // case await
    ppoolparam.pfunc = put_req_threadworker;

    // send request by thread
    if(!ThreadPoolMan::AwaitInstruct(ppoolparam)){
        S3FS_PRN_ERR("failed to setup Put Request for Thread Worker");
        return -EIO;
    }
    if(0 != thargs.result){
        // continue...
        S3FS_PRN_DBG("Put Request(%s) returns with errno(%d)", thargs.path.c_str(), thargs.result);
    }

    // reset uploaded file size
    size_orgmeta = st.st_size;

    untreated_list.ClearAll();

    if(0 == thargs.result){
        pagelist.ClearAllModified();
    }

    return thargs.result;
}

//
// ([TODO] This is a temporary modification till S3fsMultiCurl is deprecated.)
//
int FdEntity::RowFlushMultipart(PseudoFdInfo* pseudo_obj, const char* tpath)
{
    S3FS_PRN_INFO3("[tpath=%s][path=%s][pseudo_fd=%d][physical_fd=%d]", SAFESTRPTR(tpath), path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd);

    if(-1 == physical_fd || !pseudo_obj){
        return -EBADF;
    }

    int result = 0;

    if(!pseudo_obj->IsUploading()){
        // Start uploading

        // If there is no loading all of the area, loading all area.
        off_t restsize = pagelist.GetTotalUnloadedPageSize();

        // Check rest size and free disk space
        if(0 < restsize && !ReserveDiskSpace(restsize)){
           // not enough disk space
           if(0 != (result = NoCachePreMultipartUploadRequest(pseudo_obj))){
               S3FS_PRN_ERR("failed to switch multipart uploading with no cache(errno=%d)", result);
               return result;
           }
           // upload all by multipart uploading
           if(0 != (result = NoCacheLoadAndPost(pseudo_obj))){
               S3FS_PRN_ERR("failed to upload all area by multipart uploading(errno=%d)", result);
               return result;
           }

        }else{
            // enough disk space or no rest size
            std::string tmppath    = path;
            headers_t   tmporgmeta = orgmeta;

            FdManager::FreeReservedDiskSpace(restsize);

            // Load all uninitialized area(no mix multipart uploading)
            if(0 != (result = Load(/*start=*/ 0, /*size=*/ 0))){
                S3FS_PRN_ERR("failed to upload all area(errno=%d)", result);
                return result;
            }

            // backup upload file size
            struct stat st{};
            if(-1 == fstat(physical_fd, &st)){
                S3FS_PRN_ERR("fstat is failed by errno(%d), but continue...", errno);
            }

            if(pagelist.Size() > MAX_MULTIPART_CNT * S3fsCurl::GetMultipartSize()){
                S3FS_PRN_ERR("Part count exceeds %d.  Increase multipart size and try again.", MAX_MULTIPART_CNT);
                return -EFBIG;

            }else if(pagelist.Size() >= S3fsCurl::GetMultipartSize()){
                // multipart uploading
                result = multipart_upload_request(tpath ? tpath : tmppath, tmporgmeta, physical_fd);
            }else{
                // normal uploading (too small part size)

                // parameter for thread worker
                put_req_thparam thargs;
                thargs.path   = tpath ? tpath : tmppath;
                thargs.meta   = tmporgmeta;         // copy
                thargs.fd     = physical_fd;
                thargs.ahbe   = true;
                thargs.result = 0;

                // make parameter for thread pool
                thpoolman_param  ppoolparam;
                ppoolparam.args  = &thargs;
                ppoolparam.psem  = nullptr;         // case await
                ppoolparam.pfunc = put_req_threadworker;

                // send request by thread
                if(!ThreadPoolMan::AwaitInstruct(ppoolparam)){
                    S3FS_PRN_ERR("failed to setup Put Request for Thread Worker");
                    return -EIO;
                }
                if(0 != thargs.result){
                    // continue...
                    S3FS_PRN_DBG("Put Request(%s) returns with errno(%d)", (tpath ? tpath : tmppath.c_str()), thargs.result);
                }
                result = thargs.result;
            }

            // reset uploaded file size
            size_orgmeta = st.st_size;
        }
        untreated_list.ClearAll();

    }else{
        // Already start uploading

        // upload rest data
        //
        // [NOTE]
        // The parts of the multipart upload must be contiguous and in order,
        // so everything from the position following the already uploaded
        // parts to the end of the file is uploaded here.  This includes the
        // areas written after switching to the uploading without cache and
        // the areas between them(which are downloaded or zero).
        //
        if(pseudo_obj->GetNextUploadPos() < pagelist.Size()){
            if(0 != (result = NoCacheLoadAndPost(pseudo_obj, pseudo_obj->GetNextUploadPos(), 0))){
                S3FS_PRN_ERR("failed to upload rest area for file(physical_fd=%d).", physical_fd);
                return result;
            }
        }
        untreated_list.ClearAll();
        // complete multipart uploading.
        if(0 != (result = NoCacheMultipartUploadComplete(pseudo_obj))){
            S3FS_PRN_ERR("failed to complete(finish) multipart upload for file(physical_fd=%d).", physical_fd);
            return result;
        }
        // truncate file to zero
        if(-1 == ftruncate(physical_fd, 0)){
            // So the file has already been removed, skip error.
            S3FS_PRN_ERR("failed to truncate file(physical_fd=%d) to zero, but continue...", physical_fd);
        }
        // put pending headers or create new file
        if(0 != (result = UploadPendingHasLock(-1))){
            return result;
        }
    }

    if(0 == result){
        pagelist.ClearAllModified();
        pending_status = pending_status_t::NO_UPDATE_PENDING;
    }
    return result;
}

//
// ([TODO] This is a temporary modification till S3fsMultiCurl is deprecated.)
//
int FdEntity::RowFlushMixMultipart(PseudoFdInfo* pseudo_obj, const char* tpath)
{
    S3FS_PRN_INFO3("[tpath=%s][path=%s][pseudo_fd=%d][physical_fd=%d]", SAFESTRPTR(tpath), path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd);

    if(-1 == physical_fd || !pseudo_obj){
        return -EBADF;
    }

    int result = 0;

    if(!pseudo_obj->IsUploading()){
        // Start uploading

        // If there is no loading all of the area, loading all area.
        off_t restsize = pagelist.GetTotalUnloadedPageSize(/* start */ 0, /* size = all */ 0, MIN_MULTIPART_SIZE);

        // Check rest size and free disk space
        if(0 < restsize && !ReserveDiskSpace(restsize)){
           // not enough disk space
           if(0 != (result = NoCachePreMultipartUploadRequest(pseudo_obj))){
               S3FS_PRN_ERR("failed to switch multipart uploading with no cache(errno=%d)", result);
               return result;
           }
           // upload all by multipart uploading
           if(0 != (result = NoCacheLoadAndPost(pseudo_obj))){
               S3FS_PRN_ERR("failed to upload all area by multipart uploading(errno=%d)", result);
               return result;
           }

        }else{
            // enough disk space or no rest size
            std::string tmppath    = path;
            headers_t   tmporgmeta = orgmeta;

            FdManager::FreeReservedDiskSpace(restsize);

            // backup upload file size
            struct stat st{};
            if(-1 == fstat(physical_fd, &st)){
                S3FS_PRN_ERR("fstat is failed by errno(%d), but continue...", errno);
            }

            if(pagelist.Size() > MAX_MULTIPART_CNT * S3fsCurl::GetMultipartSize()){
                S3FS_PRN_ERR("Part count exceeds %d.  Increase multipart size and try again.", MAX_MULTIPART_CNT);
                return -EFBIG;

            }else if(pagelist.Size() >= S3fsCurl::GetMultipartSize()){
                // mix multipart uploading

                // This is to ensure that each part is 5MB or more.
                // If the part is less than 5MB, download it.
                fdpage_list_t dlpages;
                fdpage_list_t mixuppages;
                if(!pagelist.GetPageListsForMultipartUpload(dlpages, mixuppages, S3fsCurl::GetMultipartSize())){
                    S3FS_PRN_ERR("something error occurred during getting download pagelist.");
                    return -1;
                }

                // [TODO] should use parallel downloading
                //
                for(auto iter = dlpages.cbegin(); iter != dlpages.cend(); ++iter){
                    if(0 != (result = Load(iter->offset, iter->bytes, /*is_modified_flag=*/ true))){  // set loaded and modified flag
                        S3FS_PRN_ERR("failed to get parts(start=%lld, size=%lld) before uploading.", static_cast<long long int>(iter->offset), static_cast<long long int>(iter->bytes));
                        return result;
                    }
                }

                // multipart uploading with copy api
                result = mix_multipart_upload_request(tpath ? tpath : tmppath, tmporgmeta, physical_fd, mixuppages);

            }else{
                // normal uploading (too small part size)

                // If there are unloaded pages, they are loaded at here.
                if(0 != (result = Load(/*start=*/ 0, /*size=*/ 0))){
                    S3FS_PRN_ERR("failed to load parts before uploading object(%d)", result);
                    return result;
                }

                // parameter for thread worker
                put_req_thparam thargs;
                thargs.path   = tpath ? tpath : tmppath;
                thargs.meta   = tmporgmeta;         // copy
                thargs.fd     = physical_fd;
                thargs.ahbe   = true;
                thargs.result = 0;

                // make parameter for thread pool
                thpoolman_param  ppoolparam;
                ppoolparam.args  = &thargs;
                ppoolparam.psem  = nullptr;         // case await
                ppoolparam.pfunc = put_req_threadworker;

                // send request by thread
                if(!ThreadPoolMan::AwaitInstruct(ppoolparam)){
                    S3FS_PRN_ERR("failed to setup Put Request for Thread Worker");
                    return -EIO;
                }
                if(0 != thargs.result){
                    // continue...
                    S3FS_PRN_DBG("Put Request(%s) returns with errno(%d)", (tpath ? tpath : tmppath.c_str()), thargs.result);
                }
                result = thargs.result;
            }

            // reset uploaded file size
            size_orgmeta = st.st_size;
        }
        untreated_list.ClearAll();

    }else{
        // Already start uploading

        // upload rest data
        //
        // [NOTE]
        // The parts of the multipart upload must be contiguous and in order,
        // so everything from the position following the already uploaded
        // parts to the end of the file is uploaded here.  This includes the
        // areas written after switching to the uploading without cache and
        // the areas between them(which are downloaded or zero).
        //
        if(pseudo_obj->GetNextUploadPos() < pagelist.Size()){
            if(0 != (result = NoCacheLoadAndPost(pseudo_obj, pseudo_obj->GetNextUploadPos(), 0))){
                S3FS_PRN_ERR("failed to upload rest area for file(physical_fd=%d).", physical_fd);
                return result;
            }
        }
        untreated_list.ClearAll();
        // complete multipart uploading.
        if(0 != (result = NoCacheMultipartUploadComplete(pseudo_obj))){
            S3FS_PRN_ERR("failed to complete(finish) multipart upload for file(physical_fd=%d).", physical_fd);
            return result;
        }
        // truncate file to zero
        if(-1 == ftruncate(physical_fd, 0)){
            // So the file has already been removed, skip error.
            S3FS_PRN_ERR("failed to truncate file(physical_fd=%d) to zero, but continue...", physical_fd);
        }
        // put pending headers or create new file
        if(0 != (result = UploadPendingHasLock(-1))){
            return result;
        }
    }

    if(0 == result){
        pagelist.ClearAllModified();
        pending_status = pending_status_t::NO_UPDATE_PENDING;
    }
    return result;
}

// [NOTE]
// This method is called when a stream upload fails.
// The in-flight multipart upload(if any) is aborted, and the untreated
// list is rebuilt from the modified pages.
//
// The next flush derives the areas to upload only from the untreated
// list and the upload list(see ExtractUploadPartsFromAllArea).  If the
// untreated list were simply cleared here, a retried flush(such as the
// one in s3fs_release) would find nothing to upload, copy the stale
// object over itself and mark the modified pages clean, silently losing
// the written data.
//
void FdEntity::AbortStreamUpload(PseudoFdInfo* pseudo_obj, const std::string& strpath)
{
    // Abort the in-flight multipart upload(best effort), because its
    // uploaded parts are discarded below and a retry starts a new one.
    if(pseudo_obj->IsUploading()){
        auto upload_id = pseudo_obj->GetUploadId();
        if(upload_id){
            int result;
            if(0 != (result = abort_multipart_upload_request(strpath, *upload_id))){
                S3FS_PRN_ERR("failed to abort multipart upload by errno(%d), but continue...", result);
            }
        }
    }
    pseudo_obj->ClearUploadInfo();

    // Rebuild the untreated list from the modified pages, so that the
    // next flush uploads all modified areas again.
    untreated_list.ClearAll();
    for(auto iter = pagelist.pages.cbegin(); iter != pagelist.pages.cend(); ++iter){
        if(iter->modified && 0 < iter->bytes){
            AddUntreated(iter->offset, iter->bytes);
        }
    }
}

//
// ([TODO] This is a temporary modification till S3fsMultiCurl is deprecated.)
//
int FdEntity::RowFlushStreamMultipart(PseudoFdInfo* pseudo_obj, const char* tpath)
{
    S3FS_PRN_INFO3("[tpath=%s][path=%s][pseudo_fd=%d][physical_fd=%d][mix_upload=%s]", SAFESTRPTR(tpath), path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, (FdEntity::mixmultipart ? "true" : "false"));

    if(-1 == physical_fd || !pseudo_obj){
        return -EBADF;
    }
    int result = 0;

    // [NOTE]
    // If tpath is specified(renaming), the parts that the stream upload
    // has already uploaded belong to a multipart upload for the current
    // path, which cannot be completed under tpath.  Finish that upload
    // for the current path first, then upload the whole file to tpath
    // below.
    //
    if(tpath && path != tpath && pseudo_obj->IsUploading()){
        if(0 != (result = RowFlushStreamMultipart(pseudo_obj, nullptr))){
            return result;
        }
    }
    const std::string strpath = tpath ? tpath : path;

    if(pagelist.Size() <= S3fsCurl::GetMultipartSize()){
        //
        // Use normal upload instead of multipart upload(too small part size)
        //

        // backup upload file size
        struct stat st{};
        if(-1 == fstat(physical_fd, &st)){
            S3FS_PRN_ERR("fstat is failed by errno(%d), but continue...", errno);
        }

        // If there are unloaded pages, they are loaded at here.
        if(0 != (result = Load(/*start=*/ 0, /*size=*/ 0))){
            S3FS_PRN_ERR("failed to load parts before uploading object(%d)", result);
            return result;
        }

        // parameter for thread worker
        put_req_thparam thargs;
        thargs.path   = strpath;
        thargs.meta   = orgmeta;            // copy
        thargs.fd     = physical_fd;
        thargs.ahbe   = true;
        thargs.result = 0;

        // make parameter for thread pool
        thpoolman_param  ppoolparam;
        ppoolparam.args  = &thargs;
        ppoolparam.psem  = nullptr;         // case await
        ppoolparam.pfunc = put_req_threadworker;

        // send request by thread
        if(!ThreadPoolMan::AwaitInstruct(ppoolparam)){
            S3FS_PRN_ERR("failed to setup Put Request for Thread Worker");
            return -EIO;
        }
        if(0 != thargs.result){
            // continue...
            S3FS_PRN_DBG("Put Request(%s) returns with errno(%d)", path.c_str(), thargs.result);
        }
        result = thargs.result;

        // reset uploaded file size
        size_orgmeta = st.st_size;

        if(0 != result){
            AbortStreamUpload(pseudo_obj, strpath);
        }

    }else{
        //
        // Make upload/download/copy/cancel lists from file
        //
        // [NOTE]
        // Copy multipart upload is not available when uploading to tpath,
        // because the copy source would be the target object, which does
        // not exist yet.
        //
        mp_part_list_t  to_upload_list;
        mp_part_list_t  to_copy_list;
        mp_part_list_t  to_download_list;
        filepart_list_t cancel_uploaded_list;
        bool            wait_upload_complete = false;
        if(!pseudo_obj->ExtractUploadPartsFromAllArea(untreated_list, to_upload_list, to_copy_list, to_download_list, cancel_uploaded_list, wait_upload_complete, S3fsCurl::GetMultipartSize(), pagelist.Size(), (FdEntity::mixmultipart && nullptr == tpath))){
            S3FS_PRN_ERR("Failed to extract various upload parts list from all area: errno(EIO)");
            return -EIO;
        }

        //
        // Check total size for downloading and Download
        //
        off_t total_download_size = total_mp_part_list(to_download_list);
        if(0 < total_download_size){
            //
            // Check if there is enough free disk space for the total download size
            //
            if(!ReserveDiskSpace(total_download_size)){
                // not enough disk space
                //
                // [NOTE]
                // Because there is no left space size to download, we can't solve this anymore
                // in this case which is uploading in sequence.
                //
                S3FS_PRN_WARN("Not enough local storage(%lld byte) to cache write request for whole of the file: [path=%s][physical_fd=%d]", static_cast<long long int>(total_download_size), path.c_str(), physical_fd);
                return -ENOSPC;   // No space left on device
            }
            // enough disk space

            //
            // Download all parts
            //
            // [TODO]
            // Execute in parallel downloading with multiple thread.
            //
            for(auto download_iter = to_download_list.cbegin(); download_iter != to_download_list.cend(); ++download_iter){
                if(0 != (result = Load(download_iter->start, download_iter->size))){
                    break;
                }
            }
            FdManager::FreeReservedDiskSpace(total_download_size);
            if(0 != result){
                S3FS_PRN_ERR("failed to load uninitialized area before writing(errno=%d)", result);
                return result;
            }
        }

        //
        // Has multipart uploading already started?
        //
        if(!pseudo_obj->IsUploading()){
            //
            // Multipart uploading hasn't started yet, so start it.
            //
            if(0 != (result = PreMultipartUploadRequest(pseudo_obj, tpath))){
                return result;
            }
        }

        //
        // Output debug level information
        //
        // When canceling(overwriting) a part that has already been uploaded, output it.
        //
        if(S3fsLog::IsS3fsLogDbg()){
            for(auto cancel_iter = cancel_uploaded_list.cbegin(); cancel_iter != cancel_uploaded_list.cend(); ++cancel_iter){
                S3FS_PRN_DBG("Cancel uploaded: start(%lld), size(%lld), part number(%d)", static_cast<long long int>(cancel_iter->startpos), static_cast<long long int>(cancel_iter->size), (cancel_iter->petag ? cancel_iter->petag->part_num : -1));
            }
        }

        // [NOTE]
        // If there is a part where has already been uploading, that part
        // is re-updated after finishing uploading, so the part of the last
        // uploaded must be canceled.
        // (These are cancel_uploaded_list, cancellation processing means
        // re-uploading the same area.)
        //
        // In rare cases, the completion of the previous upload and the
        // re-upload may be reversed, causing the ETag to be reversed,
        // in which case the upload will fail.
        // To prevent this, if the upload of the same area as the re-upload
        // is incomplete, we must wait for it to complete here.
        //
        if(wait_upload_complete){
            if(0 != (result = pseudo_obj->WaitAllThreadsExit())){
                S3FS_PRN_ERR("Some cancel area uploads that were waiting to complete failed with %d.", result);
                return result;
            }
        }

        // The md5 of the SSE-C key that encrypted the source object,
        // which each copy part presents to read it.
        std::string srcssekeymd5;
        auto        ssekeyiter = orgmeta.find("x-amz-server-side-encryption-customer-key-md5");
        if(orgmeta.cend() != ssekeyiter){
            srcssekeymd5 = ssekeyiter->second;
        }

        //
        // Upload multipart and copy parts and wait exiting them
        //
        if(!pseudo_obj->ParallelMultipartUploadAll(strpath.c_str(), to_upload_list, to_copy_list, srcssekeymd5, result)){
            S3FS_PRN_ERR("Failed to upload multipart parts.");
            AbortStreamUpload(pseudo_obj, strpath);     // abort upload and rebuild untreated list
            return -EIO;
        }
        if(0 != result){
            S3FS_PRN_ERR("An error(%d) occurred in some threads that were uploading parallel multiparts, but continue to clean up..", result);
            AbortStreamUpload(pseudo_obj, strpath);     // abort upload and rebuild untreated list
            return result;
        }

        //
        // Complete uploading
        //
        auto upload_id = pseudo_obj->GetUploadId();
        etaglist_t  parts;
        if(!upload_id || !pseudo_obj->GetEtaglist(parts)){
            S3FS_PRN_ERR("There is no upload id or etag list.");
            AbortStreamUpload(pseudo_obj, strpath);     // abort upload and rebuild untreated list
            return -EIO;
        }else{
            if(0 != (result = complete_multipart_upload_request(strpath, *upload_id, parts))){
                S3FS_PRN_ERR("failed to complete multipart upload by errno(%d)", result);
                AbortStreamUpload(pseudo_obj, strpath); // abort upload and rebuild untreated list
                return result;
            }
        }

        untreated_list.ClearAll();
        pseudo_obj->ClearUploadInfo();         // clear multipart upload info

        // put pending headers or create new file
        if(0 != (result = UploadPendingHasLock(-1))){
            return result;
        }
    }

    if(0 == result){
        untreated_list.ClearAll();
        pagelist.ClearAllModified();
    }

    return result;
}

// [NOTICE]
// Need to lock before calling this method.
bool FdEntity::ReserveDiskSpace(off_t size)
{
    if(FdManager::ReserveDiskSpace(size)){
        return true;
    }

    if(!pagelist.IsModified()){
        // try to clear all cache for this fd.
        pagelist.Init(pagelist.Size(), false, false);
        if(-1 == ftruncate(physical_fd, 0) || -1 == ftruncate(physical_fd, pagelist.Size())){
            S3FS_PRN_ERR("failed to truncate temporary file(physical_fd=%d).", physical_fd);
            return false;
        }

        if(FdManager::ReserveDiskSpace(size)){
            return true;
        }
    }

    FdManager::get()->CleanupCacheDir();

    return FdManager::ReserveDiskSpace(size);
}

ssize_t FdEntity::Read(int fd, char* bytes, off_t start, size_t size, bool force_load)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);

    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), fd, physical_fd, static_cast<long long int>(start), size);

    if(-1 == physical_fd || nullptr == CheckPseudoFdFlags(fd, false)){
        S3FS_PRN_DBG("pseudo_fd(%d) to physical_fd(%d) for path(%s) is not opened or not readable", fd, physical_fd, path.c_str());
        return -EBADF;
    }

    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    if(force_load){
        pagelist.SetPageLoadedStatus(start, size, PageList::page_status::NOT_LOAD_MODIFIED);
    }

    ssize_t rsize;

    // check disk space
    if(0 < pagelist.GetTotalUnloadedPageSize(start, size)){
        // load size(for prefetch)
        size_t load_size = size;
        if(start + static_cast<ssize_t>(size) < pagelist.Size()){
            ssize_t prefetch_max_size = std::max(static_cast<off_t>(size), S3fsCurl::GetMultipartSize() * ThreadPoolMan::GetWorkerCount());

            if(start + prefetch_max_size < pagelist.Size()){
                load_size = prefetch_max_size;
            }else{
                load_size = pagelist.Size() - start;
            }
        }

        if(!ReserveDiskSpace(load_size)){
            S3FS_PRN_WARN("could not reserve disk space for pre-fetch download");
            load_size = size;
            if(!ReserveDiskSpace(load_size)){
                S3FS_PRN_ERR("could not reserve disk space for pre-fetch download");
                return -ENOSPC;
            }
        }

        // Loading
        int result = 0;
        if(0 < size){
            result = Load(start, load_size);
        }

        FdManager::FreeReservedDiskSpace(load_size);

        if(0 != result){
            S3FS_PRN_ERR("could not download. start(%lld), size(%zu), errno(%d)", static_cast<long long int>(start), size, result);
            return result;
        }
    }

    // Reading
    if(-1 == (rsize = pread(physical_fd, bytes, size, start))){
        S3FS_PRN_ERR("pread failed. errno(%d)", errno);
        return -errno;
    }
    return rsize;
}

ssize_t FdEntity::Write(int fd, const char* bytes, off_t start, size_t size)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);

    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), fd, physical_fd, static_cast<long long int>(start), size);

    PseudoFdInfo* pseudo_obj = nullptr;
    if(-1 == physical_fd || nullptr == (pseudo_obj = CheckPseudoFdFlags(fd, false))){
        S3FS_PRN_ERR("pseudo_fd(%d) to physical_fd(%d) for path(%s) is not opened or not writable", fd, physical_fd, path.c_str());
        return -EBADF;
    }

    // check if not enough disk space left BEFORE locking fd
    if(FdManager::IsCacheDir() && !FdManager::IsSafeDiskSpace(nullptr, size)){
        FdManager::get()->CleanupCacheDir();
    }
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    // check file size
    if(pagelist.Size() < start){
        // grow file size
        if(-1 == ftruncate(physical_fd, start)){
            S3FS_PRN_ERR("failed to truncate temporary file(physical_fd=%d).", physical_fd);
            return -errno;
        }
        // set untreated area
        if(!AddUntreated(pagelist.Size(), (start - pagelist.Size()))){
            S3FS_PRN_ERR("failed to set untreated area by incremental.");
            return -EIO;
        }

        // add new area
        pagelist.SetPageLoadedStatus(pagelist.Size(), start - pagelist.Size(), PageList::page_status::MODIFIED);
    }

    ssize_t wsize;
    if(nomultipart){
        // No multipart upload
        wsize = WriteNoMultipart(pseudo_obj, bytes, start, size);
    }else if(FdEntity::streamupload){
        // Stream upload
        wsize = WriteStreamUpload(pseudo_obj, bytes, start, size);
    }else if(FdEntity::mixmultipart){
        // Mix multipart upload
        wsize = WriteMixMultipart(pseudo_obj, bytes, start, size);
    }else{
        // Normal multipart upload
        wsize = WriteMultipart(pseudo_obj, bytes, start, size);
    }

    return wsize;
}

ssize_t FdEntity::WriteNoMultipart(const PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size)
{
    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, static_cast<long long int>(start), size);

    if(-1 == physical_fd || !pseudo_obj){
        S3FS_PRN_ERR("pseudo_fd(%d) to physical_fd(%d) for path(%s) is not opened or not writable", (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, path.c_str());
        return -EBADF;
    }

    int result = 0;

    if(pseudo_obj->IsUploading()){
        S3FS_PRN_ERR("Why uploading now, even though s3fs is No Multipart uploading mode.");
        return -EBADF;
    }

    // check disk space
    off_t restsize = pagelist.GetTotalUnloadedPageSize(0, start) + size;
    if(!ReserveDiskSpace(restsize)){
        // not enough disk space
        S3FS_PRN_WARN("Not enough local storage to cache write request: [path=%s][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), physical_fd, static_cast<long long int>(start), size);
        return -ENOSPC;   // No space left on device
    }

    // Load uninitialized area which starts from 0 to (start + size) before writing.
    if(0 < start){
        result = Load(0, start);
    }

    FdManager::FreeReservedDiskSpace(restsize);
    if(0 != result){
        S3FS_PRN_ERR("failed to load uninitialized area before writing(errno=%d)", result);
        return result;
    }

    // Writing
    ssize_t wsize;
    if(-1 == (wsize = pwrite(physical_fd, bytes, size, start))){
        S3FS_PRN_ERR("pwrite failed. errno(%d)", errno);
        return -errno;
    }
    if(0 < wsize){
        pagelist.SetPageLoadedStatus(start, wsize, PageList::page_status::LOAD_MODIFIED);
        AddUntreated(start, wsize);
    }

    // Load uninitialized area which starts from (start + size) to EOF after writing.
    if(pagelist.Size() > start + static_cast<off_t>(size)){
        result = Load(start + size, pagelist.Size());
        if(0 != result){
            S3FS_PRN_ERR("failed to load uninitialized area after writing(errno=%d)", result);
            return result;
        }
    }

    return wsize;
}

ssize_t FdEntity::WriteMultipart(PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size)
{
    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, static_cast<long long int>(start), size);

    if(-1 == physical_fd || !pseudo_obj){
        S3FS_PRN_ERR("pseudo_fd(%d) to physical_fd(%d) for path(%s) is not opened or not writable", (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, path.c_str());
        return -EBADF;
    }

    int result = 0;

    if(!pseudo_obj->IsUploading()){
        // check disk space
        off_t restsize = pagelist.GetTotalUnloadedPageSize(0, start) + size;
        if(ReserveDiskSpace(restsize)){
            // enough disk space

            // Load uninitialized area which starts from 0 to (start + size) before writing.
            if(0 < start){
                result = Load(0, start);
            }

            FdManager::FreeReservedDiskSpace(restsize);
            if(0 != result){
                S3FS_PRN_ERR("failed to load uninitialized area before writing(errno=%d)", result);
                return result;
            }
        }else{
            // not enough disk space
            if((start + static_cast<off_t>(size)) <= S3fsCurl::GetMultipartSize()){
                S3FS_PRN_WARN("Not enough local storage to cache write request till multipart upload can start: [path=%s][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), physical_fd, static_cast<long long int>(start), size);
                return -ENOSPC;   // No space left on device
            }
            if(0 != (result = NoCachePreMultipartUploadRequest(pseudo_obj))){
                S3FS_PRN_ERR("failed to switch multipart uploading with no cache(errno=%d)", result);
                return result;
            }
            // start multipart uploading with the whole area in front of
            // this write(nothing to upload yet if the write is at offset 0)
            if(0 < start){
                if(0 != (result = NoCacheLoadAndPost(pseudo_obj, 0, start))){
                    S3FS_PRN_ERR("failed to load uninitialized area and multipart uploading it(errno=%d)", result);
                    return result;
                }
                // only the uploaded area is treated now, the rest is
                // uploaded by the flush at close
                untreated_list.ClearParts(0, start);
            }
        }
    }else{
        // already start multipart uploading

        // [NOTE]
        // The parts of the multipart upload must be uploaded in order, and
        // the local bytes before the already uploaded position have been
        // discarded, so a write before that position can no longer be
        // stored.  Refuse it instead of corrupting the upload.
        //
        if(start < pseudo_obj->GetNextUploadPos()){
            S3FS_PRN_ERR("could not write at offset(%lld) before the already uploaded position(%lld) in multipart uploading without cache(path=%s).", static_cast<long long int>(start), static_cast<long long int>(pseudo_obj->GetNextUploadPos()), path.c_str());
            return -ENOSPC;
        }
    }

    // Writing
    ssize_t wsize;
    if(-1 == (wsize = pwrite(physical_fd, bytes, size, start))){
        S3FS_PRN_ERR("pwrite failed. errno(%d)", errno);
        return -errno;
    }
    if(0 < wsize){
        pagelist.SetPageLoadedStatus(start, wsize, PageList::page_status::LOAD_MODIFIED);
        AddUntreated(start, wsize);
    }

    // Load uninitialized area which starts from (start + size) to EOF after writing.
    if(pagelist.Size() > start + static_cast<off_t>(size)){
        result = Load(start + size, pagelist.Size());
        if(0 != result){
            S3FS_PRN_ERR("failed to load uninitialized area after writing(errno=%d)", result);
            return result;
        }
    }

    // check multipart uploading
    if(pseudo_obj->IsUploading()){
        // get last untreated part(maximum size is multipart size)
        off_t untreated_start = 0;
        off_t untreated_size  = 0;
        if(untreated_list.GetLastUpdatedPart(untreated_start, untreated_size, S3fsCurl::GetMultipartSize()) && untreated_start == pseudo_obj->GetNextUploadPos()){
            // when multipart max size is reached and the part directly
            // follows the already uploaded parts(other parts are left to
            // the flush at close)
            if(0 != (result = NoCacheMultipartUploadRequest(pseudo_obj, physical_fd, untreated_start, untreated_size))){
                S3FS_PRN_ERR("failed to multipart upload(start=%lld, size=%lld) for file(physical_fd=%d).", static_cast<long long int>(untreated_start), static_cast<long long int>(untreated_size), physical_fd);
                return result;
            }

            // release the local bytes of the uploaded part
            FreeUploadedRange(untreated_start, untreated_size);
            untreated_list.ClearParts(untreated_start, untreated_size);
        }
    }
    return wsize;
}

ssize_t FdEntity::WriteMixMultipart(PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size)
{
    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, static_cast<long long int>(start), size);

    if(-1 == physical_fd || !pseudo_obj){
        S3FS_PRN_ERR("pseudo_fd(%d) to physical_fd(%d) for path(%s) is not opened or not writable", (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, path.c_str());
        return -EBADF;
    }

    int result;

    if(!pseudo_obj->IsUploading()){
        // check disk space
        off_t restsize = pagelist.GetTotalUnloadedPageSize(0, start, MIN_MULTIPART_SIZE) + size;
        if(ReserveDiskSpace(restsize)){
            // enough disk space
            FdManager::FreeReservedDiskSpace(restsize);
        }else{
            // not enough disk space
            if((start + static_cast<off_t>(size)) <= S3fsCurl::GetMultipartSize()){
                S3FS_PRN_WARN("Not enough local storage to cache write request till multipart upload can start: [path=%s][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), physical_fd, static_cast<long long int>(start), size);
                return -ENOSPC;   // No space left on device
            }
            if(0 != (result = NoCachePreMultipartUploadRequest(pseudo_obj))){
                S3FS_PRN_ERR("failed to switch multipart uploading with no cache(errno=%d)", result);
                return result;
            }
            // start multipart uploading with the whole area in front of
            // this write(nothing to upload yet if the write is at offset 0)
            if(0 < start){
                if(0 != (result = NoCacheLoadAndPost(pseudo_obj, 0, start))){
                    S3FS_PRN_ERR("failed to load uninitialized area and multipart uploading it(errno=%d)", result);
                    return result;
                }
                // only the uploaded area is treated now, the rest is
                // uploaded by the flush at close
                untreated_list.ClearParts(0, start);
            }
        }
    }else{
        // already start multipart uploading

        // [NOTE]
        // The parts of the multipart upload must be uploaded in order, and
        // the local bytes before the already uploaded position have been
        // discarded, so a write before that position can no longer be
        // stored.  Refuse it instead of corrupting the upload.
        //
        if(start < pseudo_obj->GetNextUploadPos()){
            S3FS_PRN_ERR("could not write at offset(%lld) before the already uploaded position(%lld) in multipart uploading without cache(path=%s).", static_cast<long long int>(start), static_cast<long long int>(pseudo_obj->GetNextUploadPos()), path.c_str());
            return -ENOSPC;
        }
    }

    // Writing
    ssize_t wsize;
    if(-1 == (wsize = pwrite(physical_fd, bytes, size, start))){
        S3FS_PRN_ERR("pwrite failed. errno(%d)", errno);
        return -errno;
    }
    if(0 < wsize){
        pagelist.SetPageLoadedStatus(start, wsize, PageList::page_status::LOAD_MODIFIED);
        AddUntreated(start, wsize);
    }

    // check multipart uploading
    if(pseudo_obj->IsUploading()){
        // get last untreated part(maximum size is multipart size)
        off_t untreated_start = 0;
        off_t untreated_size  = 0;
        if(untreated_list.GetLastUpdatedPart(untreated_start, untreated_size, S3fsCurl::GetMultipartSize()) && untreated_start == pseudo_obj->GetNextUploadPos()){
            // when multipart max size is reached and the part directly
            // follows the already uploaded parts(other parts are left to
            // the flush at close)
            if(0 != (result = NoCacheMultipartUploadRequest(pseudo_obj, physical_fd, untreated_start, untreated_size))){
                S3FS_PRN_ERR("failed to multipart upload(start=%lld, size=%lld) for file(physical_fd=%d).", static_cast<long long int>(untreated_start), static_cast<long long int>(untreated_size), physical_fd);
                return result;
            }

            // release the local bytes of the uploaded part
            FreeUploadedRange(untreated_start, untreated_size);
            untreated_list.ClearParts(untreated_start, untreated_size);
        }
    }
    return wsize;
}

//
// On Stream upload, the uploading is executed in another thread when the
// written area exceeds the maximum size of multipart upload.
//
ssize_t FdEntity::WriteStreamUpload(PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size)
{
    S3FS_PRN_DBG("[path=%s][pseudo_fd=%d][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, static_cast<long long int>(start), size);

    if(-1 == physical_fd || !pseudo_obj){
        S3FS_PRN_ERR("pseudo_fd(%d) to physical_fd(%d) for path(%s) is not opened or not writable", (pseudo_obj ? pseudo_obj->GetPseudoFd() : -1), physical_fd, path.c_str());
        return -EBADF;
    }

    // Writing
    ssize_t wsize;
    if(-1 == (wsize = pwrite(physical_fd, bytes, size, start))){
        S3FS_PRN_ERR("pwrite failed. errno(%d)", errno);
        return -errno;
    }
    if(0 < wsize){
        pagelist.SetPageLoadedStatus(start, wsize, PageList::page_status::LOAD_MODIFIED);
        AddUntreated(start, wsize);
    }

    // Check and Upload
    //
    // If the last updated Untreated area exceeds the maximum upload size,
    // upload processing is performed.
    //
    headers_t tmporgmeta  = orgmeta;
    bool      isuploading = pseudo_obj->IsUploading();
    ssize_t   result;
    if(0 != (result = pseudo_obj->UploadBoundaryLastUntreatedArea(path.c_str(), tmporgmeta, this))){
        S3FS_PRN_ERR("Failed to upload the last untreated parts(area) : result=%zd", result);
        return result;
    }

    if(!isuploading && pseudo_obj->IsUploading()){
        // Clear the dirty flag, because the meta data is updated.
        pending_status = pending_status_t::NO_UPDATE_PENDING;
    }

    return wsize;
}

// [NOTE]
// Returns true if merged to orgmeta.
// If true is returned, the caller can update the header.
// If it is false, do not update the header because multipart upload is in progress.
// In this case, the header is pending internally and is updated after the upload
// is complete(flush file).
//
bool FdEntity::MergeOrgMeta(headers_t& updatemeta)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    merge_headers(orgmeta, updatemeta, true);      // overwrite all keys

    // [NOTE]
    // this is special cases, we remove the key which has empty values.
    for(auto hiter = orgmeta.cbegin(); hiter != orgmeta.cend(); ){
        if(hiter->second.empty()){
            hiter = orgmeta.erase(hiter);
        }else{
            ++hiter;
        }
    }
    updatemeta = orgmeta;
    orgmeta.erase("x-amz-copy-source");

    // update ctime/mtime/atime
    struct timespec mtime = get_mtime(updatemeta, false);      // not overcheck
    struct timespec ctime = get_ctime(updatemeta, false);      // not overcheck
    struct timespec atime = get_atime(updatemeta, false);      // not overcheck

    timestamps.SetAll(ctime, atime, mtime);                    // set all timespecs to internal data

    if(pending_status_t::NO_UPDATE_PENDING == pending_status && (IsUploading() || pagelist.IsModified())){
        pending_status = pending_status_t::UPDATE_META_PENDING;
    }

    return (pending_status_t::NO_UPDATE_PENDING != pending_status);
}

bool FdEntity::GetOrgMeta(headers_t& meta) const
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    meta = orgmeta;
    return true;
}

int FdEntity::UploadPendingHasLock(int fd)
{
    int result;

    // [NOTE]
    // Pushing the pending headers of a detached entity would replace the
    // metadata of the object which was renamed over its path(see Detach).
    //
    if(IsDetached()){
        pending_status = pending_status_t::NO_UPDATE_PENDING;
        return 0;
    }

    if(pending_status_t::NO_UPDATE_PENDING == pending_status){
       // nothing to do
       result = 0;

    }else if(pending_status_t::UPDATE_META_PENDING == pending_status){
        headers_t updatemeta = orgmeta;
        updatemeta["x-amz-copy-source"]        = urlEncodePath(service_path + S3fsCred::GetBucket() + get_realpath(path.c_str()));
        updatemeta["x-amz-metadata-directive"] = "REPLACE";

        // put headers, no need to update mtime to avoid dead lock
        result = put_headers(path.c_str(), updatemeta, true);
        if(0 != result){
            S3FS_PRN_ERR("failed to put header after flushing file(%s) by(%d).", path.c_str(), result);
        }else{
            pending_status = pending_status_t::NO_UPDATE_PENDING;
        }

    }else{  // CREATE_FILE_PENDING == pending_status
        if(-1 == fd){
            S3FS_PRN_ERR("could not create a new file(%s), because fd is not specified.", path.c_str());
            result = -EBADF;
        }else{
            result = RowFlushHasLock(fd, nullptr, true);
            if(0 != result){
                S3FS_PRN_ERR("failed to flush for file(%s) by(%d).", path.c_str(), result);
            }else{
                pending_status = pending_status_t::NO_UPDATE_PENDING;
            }
        }
    }
    return result;
}

// [NOTE]
// For systems where the fallocate function cannot be detected, use a dummy function.
// ex. OSX
//
#ifndef HAVE_FALLOCATE
static int fallocate(int /*fd*/, int /*mode*/, off_t /*offset*/, off_t /*len*/)
{
    errno = ENOSYS;     // This is a bad idea, but the caller can handle it simply.
    return -1;
}
#endif  // HAVE_FALLOCATE

// [NOTE]
// If HAVE_FALLOCATE is undefined, or versions prior to 2.6.38(fallocate function exists),
// following flags are undefined. Then we need these symbols defined in fallocate, so we
// define them here.
// The definitions are copied from linux/falloc.h, but if HAVE_FALLOCATE is undefined,
// these values can be anything.
//
#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE     0x02 /* de-allocates range */
#endif
#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE      0x01
#endif

// [NOTE]
// This method punches an area(on cache file) that has no data at the time it is called.
// This is called to prevent the cache file from growing.
// However, this method uses the non-portable(Linux specific) system call fallocate().
// Also, depending on the file system, FALLOC_FL_PUNCH_HOLE mode may not work and HOLE
// will not open.(Filesystems for which this method works are ext4, btrfs, xfs, etc.)
//
bool FdEntity::PunchHole(off_t start, size_t size)
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    S3FS_PRN_DBG("[path=%s][physical_fd=%d][offset=%lld][size=%zu]", path.c_str(), physical_fd, static_cast<long long int>(start), size);

    if(-1 == physical_fd){
        return false;
    }

    // get page list that have no data
    fdpage_list_t   nodata_pages;
    if(!pagelist.GetNoDataPageLists(nodata_pages)){
        S3FS_PRN_ERR("failed to get page list that have no data.");
        return false;
    }
    if(nodata_pages.empty()){
        S3FS_PRN_DBG("there is no page list that have no data, so nothing to do.");
        return true;
    }

    // try to punch hole to file
    for(auto iter = nodata_pages.cbegin(); iter != nodata_pages.cend(); ++iter){
        if(0 != fallocate(physical_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, iter->offset, iter->bytes)){
            if(ENOSYS == errno || EOPNOTSUPP == errno){
                S3FS_PRN_ERR("failed to fallocate for punching hole to file with errno(%d), it maybe the fallocate function is not implemented in this kernel, or the file system does not support FALLOC_FL_PUNCH_HOLE.", errno);
            }else{
                S3FS_PRN_ERR("failed to fallocate for punching hole to file with errno(%d)", errno);
            }
            return false;
        }
        if(!pagelist.SetPageLoadedStatus(iter->offset, iter->bytes, PageList::page_status::NOT_LOAD_MODIFIED)){
            S3FS_PRN_ERR("succeed to punch HOLEs in the cache file, but failed to update the cache stat.");
            return false;
        }
        S3FS_PRN_DBG("made a hole at [%lld - %lld bytes](into a boundary) of the cache file.", static_cast<long long int>(iter->offset), static_cast<long long int>(iter->bytes));
    }
    return true;
}

// [NOTE]
// Releases the local bytes of the area [start, start + size) which has been
// uploaded by the multipart uploading without cache.
// If no area after it still has local bytes, the file is shrunk to zero and
// restored to its length, which releases the disk space on any file system.
// (The areas in front of it were uploaded earlier and already released.)
// Otherwise a hole is punched over the area only, which is a best effort
// like PunchHole(Linux specific), and on failure the bytes are kept.
//
void FdEntity::FreeUploadedRange(off_t start, off_t size)
{
    S3FS_PRN_DBG("[path=%s][physical_fd=%d][offset=%lld][size=%lld]", path.c_str(), physical_fd, static_cast<long long int>(start), static_cast<long long int>(size));

    bool has_local_data_after = false;
    for(auto iter = pagelist.pages.cbegin(); iter != pagelist.pages.cend(); ++iter){
        if((iter->loaded || iter->modified) && (start + size) < iter->next()){
            has_local_data_after = true;
            break;
        }
    }
    if(!has_local_data_after){
        // [NOTE]
        // truncate file to zero and restore the length: after this, the file
        // length is (start + size), but the file does not use any disk space.
        //
        if(-1 == ftruncate(physical_fd, 0) || -1 == ftruncate(physical_fd, (start + size))){
            S3FS_PRN_ERR("failed to truncate file(physical_fd=%d), but continue...", physical_fd);
        }
    }else{
        if(0 != fallocate(physical_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, start, size)){
            S3FS_PRN_WARN("failed to punch a hole to file(physical_fd=%d) by errno(%d), could not release the disk space, but continue...", physical_fd, errno);
        }
    }
}

// [NOTE]
// Indicate that a new file's is dirty.
// This ensures that both metadata and data are synced during flush.
//
void FdEntity::MarkDirtyNewFile()
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    pagelist.Init(0, false, true);
    pending_status = pending_status_t::CREATE_FILE_PENDING;
}

bool FdEntity::IsDirtyNewFile() const
{
    const std::lock_guard<std::mutex> lock(fdent_data_lock);

    return (pending_status_t::CREATE_FILE_PENDING == pending_status);
}

// [NOTE]
// The fdatasync call only uploads the content but does not update
// the meta data. In the flush call, if there is no update contents,
// need to upload only metadata, so use these functions.
//
void FdEntity::MarkDirtyMetadata()
{
    const std::lock_guard<std::mutex> lock(fdent_lock);
    const std::lock_guard<std::mutex> data_lock(fdent_data_lock);

    if(pending_status_t::NO_UPDATE_PENDING == pending_status){
        pending_status = pending_status_t::UPDATE_META_PENDING;
    }
}

bool FdEntity::IsDirtyMetadata() const
{
    return (pending_status_t::UPDATE_META_PENDING == pending_status);
}

bool FdEntity::AddUntreated(off_t start, off_t size)
{
    bool result = untreated_list.AddPart(start, size);
    if(!result){
        S3FS_PRN_DBG("Failed adding untreated area part.");
    }else if(S3fsLog::IsS3fsLogDbg()){
        untreated_list.Dump();
    }

    return result;
}

bool FdEntity::GetLastUpdateUntreatedPart(off_t& start, off_t& size) const
{
    // Get last untreated area
    if(!untreated_list.GetLastUpdatePart(start, size)){
        return false;
    }
    return true;
}

bool FdEntity::ReplaceLastUpdateUntreatedPart(off_t front_start, off_t front_size, off_t behind_start, off_t behind_size)
{
    if(0 < front_size){
        if(!untreated_list.ReplaceLastUpdatePart(front_start, front_size)){
            return false;
        }
    }else{
        if(!untreated_list.RemoveLastUpdatePart()){
            return false;
        }
    }
    if(0 < behind_size){
        if(!untreated_list.AddPart(behind_start, behind_size)){
            return false;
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
