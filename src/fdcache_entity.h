/*
 * s3fs - FUSE-based file system backed by Amazon S3
 *
 * Copyright(C) 2007 Randy Rizun <rrizun@gmail.com>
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

#ifndef S3FS_FDCACHE_ENTITY_H_
#define S3FS_FDCACHE_ENTITY_H_

#include <atomic>
#include <cstdint>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include "common.h"
#include "fdcache_page.h"
#include "fdcache_untreated.h"
#include "metaheader.h"
#include "s3fs_util.h"
#include "filetimes.h"

//----------------------------------------------
// Typedef
//----------------------------------------------
class PseudoFdInfo;
using fdinfo_map_t = std::map<int, std::unique_ptr<PseudoFdInfo>>;

//------------------------------------------------
// class FdEntity
//------------------------------------------------
class FdEntity : public std::enable_shared_from_this<FdEntity>
{
    private:
        // [NOTE]
        // Distinguish between meta pending and new file creation pending,
        // because the processing(request) at these updates is different.
        // Therefore, the pending state is expressed by this enum type.
        //
        enum class pending_status_t : uint8_t {
            NO_UPDATE_PENDING = 0,
            UPDATE_META_PENDING,        // pending meta header
            CREATE_FILE_PENDING         // pending file creation and meta header
        };

        static bool     mixmultipart;   // whether multipart uploading can use copy api.
        static bool     streamupload;   // whether stream uploading.

        mutable std::mutex fdent_lock;
        std::string        path            GUARDED_BY(fdent_lock);       // object path
        int                physical_fd     GUARDED_BY(fdent_lock);       // physical file(cache or temporary file) descriptor
        UntreatedParts     untreated_list  GUARDED_BY(fdent_lock);       // list of untreated parts that have been written and not yet uploaded(for streamupload)
        fdinfo_map_t       pseudo_fd_map   GUARDED_BY(fdent_lock);       // pseudo file descriptor information map
        std::unique_ptr<FILE, decltype(&s3fs_fclose)> pfile GUARDED_BY(fdent_lock) = {nullptr, &s3fs_fclose};  // file pointer(tmp file or cache file)
        ino_t              inode           GUARDED_BY(fdent_lock);       // inode number for cache file
        headers_t          orgmeta         GUARDED_BY(fdent_lock);       // original headers at opening
        off_t              size_orgmeta    GUARDED_BY(fdent_lock);       // original file size in original headers

        mutable std::mutex fdent_data_lock ACQUIRED_AFTER(fdent_lock);   // protects the following members
        PageList           pagelist       GUARDED_BY(fdent_data_lock);
        std::string        cachepath      GUARDED_BY(fdent_data_lock);   // local cache file path
                                                                         // (if this is empty, does not load/save pagelist.)
        std::string        mirrorpath     GUARDED_BY(fdent_data_lock);   // mirror file path to local cache file path
        pending_status_t   pending_status GUARDED_BY(fdent_data_lock);   // status for new file creation and meta update
        FileTimes          timestamps     GUARDED_BY(fdent_data_lock);   // file timestamps(atime/ctime/mtime)
        mutable std::mutex ro_path_lock;                                 // for only the ro_path variable
        std::string        ro_path        GUARDED_BY(ro_path_lock);      // holds the same value as "path". this is used as a backup(read-only variable) by special functions only.
        std::atomic<bool>  is_detached{false};                           // true after another object has been renamed over "path"(see Detach)

    private:
        static int FillFile(int fd, unsigned char byte, off_t size, off_t start);
        static int CopyFdBytes(int srcfd, int dstfd, off_t start, off_t size);
        static ino_t GetInode(int fd);

        void Clear();
        ino_t GetInode() const REQUIRES(FdEntity::fdent_data_lock);
        int OpenMirrorFile() REQUIRES(FdEntity::fdent_data_lock);
        [[nodiscard]] int NoCacheLoadAndPost(PseudoFdInfo* pseudo_obj, off_t start = 0, off_t size = 0) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);    // size=0 means loading to end
        void FreeUploadedRange(off_t start, off_t size) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        PseudoFdInfo* CheckPseudoFdFlags(int fd, bool writable) REQUIRES(FdEntity::fdent_lock);
        bool IsUploading() const REQUIRES(FdEntity::fdent_lock);
        int SetCtimeHasLock(struct timespec time) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        int SetAtimeHasLock(struct timespec time) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        int SetMtimeHasLock(struct timespec time) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        int SetFileTimesHasLock(const FileTimes& ts_times) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        bool SetAllStatus(bool is_loaded) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        bool SetAllStatusUnloaded() REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock) { return SetAllStatus(false); }
        [[nodiscard]] int PreMultipartUploadRequest(PseudoFdInfo* pseudo_obj, const char* tpath = nullptr) REQUIRES(FdEntity::fdent_lock, fdent_data_lock);
        [[nodiscard]] int NoCachePreMultipartUploadRequest(PseudoFdInfo* pseudo_obj) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        [[nodiscard]] int NoCacheMultipartUploadRequest(PseudoFdInfo* pseudo_obj, int tgfd, off_t start, off_t size) REQUIRES(FdEntity::fdent_lock);
        [[nodiscard]] int NoCacheMultipartUploadComplete(PseudoFdInfo* pseudo_obj) REQUIRES(FdEntity::fdent_lock);
        [[nodiscard]] int RowFlushHasLock(int fd, const char* tpath, bool force_sync) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        [[nodiscard]] int RowFlushNoMultipart(const PseudoFdInfo* pseudo_obj, const char* tpath) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        [[nodiscard]] int RowFlushMultipart(PseudoFdInfo* pseudo_obj, const char* tpath) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        [[nodiscard]] int RowFlushMixMultipart(PseudoFdInfo* pseudo_obj, const char* tpath) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        [[nodiscard]] int RowFlushStreamMultipart(PseudoFdInfo* pseudo_obj, const char* tpath) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        void AbortStreamUpload(PseudoFdInfo* pseudo_obj, const std::string& strpath) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        ssize_t WriteNoMultipart(const PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        ssize_t WriteMultipart(PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        ssize_t WriteMixMultipart(PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);
        ssize_t WriteStreamUpload(PseudoFdInfo* pseudo_obj, const char* bytes, off_t start, size_t size) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);

        [[nodiscard]] int UploadPendingHasLock(int fd) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);

        bool ReserveDiskSpace(off_t size) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);

        bool AddUntreated(off_t start, off_t size) REQUIRES(FdEntity::fdent_lock);

        bool IsDirtyMetadata() const REQUIRES(FdEntity::fdent_data_lock);

        std::shared_ptr<FdEntity> get_shared_ptr() { return shared_from_this(); }

    public:
        static bool GetNoMixMultipart() { return mixmultipart; }
        static bool SetNoMixMultipart();
        static bool GetStreamUpload() { return streamupload; }
        static bool SetStreamUpload(bool isstream);

        explicit FdEntity(const char* tpath = nullptr, const char* cpath = nullptr);
        ~FdEntity();
        FdEntity(const FdEntity&) = delete;
        FdEntity(FdEntity&&) = delete;
        FdEntity& operator=(const FdEntity&) = delete;
        FdEntity& operator=(FdEntity&&) = delete;

        void Close(int fd);
        bool IsOpen() const {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return (-1 != physical_fd);
        }
        bool FindPseudoFd(int fd) const {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return FindPseudoFdWithLock(fd);
        }
        bool FindPseudoFdWithLock(int fd) const REQUIRES(FdEntity::fdent_lock);
        std::string GetROPath() const {
            const std::lock_guard<std::mutex> ro_lock(ro_path_lock);
            return ro_path;
        }
        // [NOTE]
        // Detaching marks that another object has been renamed over this entity's
        // path, so the entity no longer has a name in the file system.  It is kept
        // alive for the processes which still have it open and can still be found
        // by their pseudo fd, but it must not be found by a lookup by path, and its
        // contents must not be written back: that would overwrite the object which
        // was renamed in.  This mirrors rename(2), which discards the inode it
        // replaces once the last descriptor on it is closed.
        //
        // The flag is atomic so that it can be read without taking any lock of
        // this entity, and set while FdManager holds only fd_manager_lock.
        //
        void Detach() {
            is_detached.store(true);
        }
        bool IsDetached() const {
            return is_detached.load();
        }
        [[nodiscard]] int Open(const headers_t* pmeta, off_t size, const FileTimes& ts_times, int flags);

        [[nodiscard]] int LoadAll(int fd, off_t* size = nullptr, bool force_load = false);
        int Dup(int fd) {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return DupWithLock(fd);
        }
        int DupWithLock(int fd) REQUIRES(FdEntity::fdent_lock);
        int OpenPseudoFd(int flags = O_RDONLY);
        int GetOpenCount() const {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return GetOpenCountHasLock();
        }
        int GetOpenCountHasLock() const REQUIRES(FdEntity::fdent_lock);
        bool HasWritableFd() const;
        std::string GetPath() const
        {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return path;
        }
        bool RenamePath(const std::string& newpath, std::string& fentmapkey);
        int GetPhysicalFd() const REQUIRES(FdEntity::fdent_lock) { return physical_fd; }
        bool IsModified() const;
        bool MergeOrgMeta(headers_t& updatemeta);
        bool GetOrgMeta(headers_t& meta) const;

        [[nodiscard]] int UploadPending(int fd) {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            const std::lock_guard<std::mutex> lock_data(fdent_data_lock);
            return UploadPendingHasLock(fd);
        }
        bool HaveUploadPending() const {
            const std::lock_guard<std::mutex> lock_data(fdent_data_lock);
            return (pending_status_t::NO_UPDATE_PENDING != pending_status);
        }

        bool GetStats(struct stat& st) const {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return GetStatsHasLock(st);
        }
        bool GetStatsHasLock(struct stat& st) const REQUIRES(FdEntity::fdent_lock);

        int SetCtime(struct timespec time) {
           const std::lock_guard<std::mutex> lock(fdent_lock);
           const std::lock_guard<std::mutex> lock2(fdent_data_lock);
           return SetCtimeHasLock(time);
        }
        int SetAtime(struct timespec time) {
           const std::lock_guard<std::mutex> lock(fdent_lock);
           const std::lock_guard<std::mutex> lock2(fdent_data_lock);
           return SetAtimeHasLock(time);
        }
        int SetMtime(struct timespec time) {
           const std::lock_guard<std::mutex> lock(fdent_lock);
           const std::lock_guard<std::mutex> lock2(fdent_data_lock);
           return SetMtimeHasLock(time);
        }

        std::optional<off_t> GetSize() const;
        std::optional<std::string> GetXattr() const;
        bool SetXattr(const std::string& xattr);
        bool SetMode(mode_t mode) {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return SetModeHasLock(mode);
        }
        bool SetModeHasLock(mode_t mode) REQUIRES(FdEntity::fdent_lock);
        bool SetUId(uid_t uid) {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return SetUIdHasLock(uid);
        }
        bool SetUIdHasLock(uid_t uid) REQUIRES(FdEntity::fdent_lock);
        bool SetGId(gid_t gid) {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            return SetGIdHasLock(gid);
        }
        bool SetGIdHasLock(gid_t gid) REQUIRES(FdEntity::fdent_lock);
        bool SetContentType(const char* path);
        bool GetStatsFromMeta(struct stat& st) const;

        [[nodiscard]] int Load(off_t start, off_t size, bool is_modified_flag = false) REQUIRES(FdEntity::fdent_lock, FdEntity::fdent_data_lock);  // size=0 means loading to end

        off_t BytesModified() const;
        [[nodiscard]] int RowFlush(int fd, const char* tpath, bool force_sync = false) {
            const std::lock_guard<std::mutex> lock(fdent_lock);
            const std::lock_guard<std::mutex> lock_data(fdent_data_lock);
            return RowFlushHasLock(fd, tpath, force_sync);
        }
        [[nodiscard]] int Flush(int fd, bool force_sync = false) {
            return RowFlush(fd, nullptr, force_sync);
        }

        ssize_t Read(int fd, char* bytes, off_t start, size_t size, bool force_load = false);
        ssize_t Write(int fd, const char* bytes, off_t start, size_t size);

        bool PunchHole(off_t start = 0, size_t size = 0);

        void MarkDirtyNewFile();
        bool IsDirtyNewFile() const;
        void MarkDirtyMetadata();

        bool GetLastUpdateUntreatedPart(off_t& start, off_t& size) const REQUIRES(FdEntity::fdent_lock);
        bool ReplaceLastUpdateUntreatedPart(off_t front_start, off_t front_size, off_t behind_start, off_t behind_size) REQUIRES(FdEntity::fdent_lock);

        // Intentionally unimplemented -- for lock checking only.
        std::mutex* GetMutex() RETURN_CAPABILITY(fdent_lock);
};

using fdent_map_t = std::map<std::string, std::shared_ptr<FdEntity>>;           // key=path, value=FdEntity

#endif // S3FS_FDCACHE_ENTITY_H_

/*
* Local variables:
* tab-width: 4
* c-basic-offset: 4
* End:
* vim600: expandtab sw=4 ts=4 fdm=marker
* vim<600: expandtab sw=4 ts=4
*/
