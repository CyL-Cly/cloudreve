package yun139

import (
	"encoding/json"
)

// 中国移动云盘（139）personal-kd-njs 开放接口的数据结构。
// 所有接口均为 POST + application/json，响应外层统一为
// {success, code, message, data}。

const (
	// 文件类型
	entryTypeFile   = "file"
	entryTypeFolder = "folder"

	// 重名处理方式
	renameModeAutoRename = "auto_rename"
	renameModeRefuse     = "refuse"

	// 异步任务状态
	taskStatusSucceed = "Succeed"
	taskStatusFailed  = "Failed"

	// 服务端返回的根目录 ID
	rootFileID = "/"

	defaultAPIBase = "https://personal-kd-njs.yun.139.com"
	defaultChannel = "10000023"
)

// refreshTokenData 是 /user/auth/refreshToken 的数据体。
// Token 是新的登录令牌，形态与原令牌一致；ExpireTime 为有效期秒数（实测恒为 2592000）。
type refreshTokenData struct {
	Token      string `json:"token"`
	ExpireTime int64  `json:"expireTime"`
}

// envelope 是所有接口的统一响应外层。
type envelope struct {
	Success bool            `json:"success"`
	Code    string          `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// Entry 是网盘中的一个文件或目录。
type Entry struct {
	FileID       string `json:"fileId"`
	ParentFileID string `json:"parentFileId"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	Category     string `json:"category"`
	FileExt      string `json:"fileExtension"`
	Size         int64  `json:"size"`
	CreatedAt    string `json:"createdAt"`
	UpdatedAt    string `json:"updatedAt"`
	TrashedAt    string `json:"trashedAt"`
	ContentHash  string `json:"contentHash"`
	Starred      bool   `json:"starred"`
	SystemDir    bool   `json:"systemDir"`
}

// IsDir 判断条目是否为目录。
func (e *Entry) IsDir() bool {
	return e.Type == entryTypeFolder
}

// listData 是 /hcy/file/list 的数据体。
type listData struct {
	Items              []Entry   `json:"items"`
	NextPageCursor     *string   `json:"nextPageCursor"`
	ParentFilePathInfo *pathInfo `json:"parentFilePathInfo"`
}

// pathInfo 是路径信息，namePath/idPath 形如 "root:/a/b"。
type pathInfo struct {
	NamePath string `json:"namePath"`
	IDPath   string `json:"idPath"`
}

// createData 是 /hcy/file/create 的数据体。
type createData struct {
	ParentFileID string     `json:"parentFileId"`
	FileID       string     `json:"fileId"`
	Type         string     `json:"type"`
	FileName     string     `json:"fileName"`
	RapidUpload  bool       `json:"rapidUpload"`
	UploadID     string     `json:"uploadId"`
	PartInfos    []partInfo `json:"partInfos"`
}

// partInfo 是分片上传的预签名信息。
type partInfo struct {
	PartNumber int     `json:"partNumber"`
	PartSize   *int64  `json:"partSize"`
	UploadURL  string  `json:"uploadUrl"`
	ETag       *string `json:"etag"`
}

// downloadData 是 /hcy/file/getDownloadUrl 的数据体。
type downloadData struct {
	FileID      string `json:"fileId"`
	URL         string `json:"url"`
	Expiration  string `json:"expiration"`
	Size        int64  `json:"size"`
	ContentHash string `json:"contentHash"`
}

// taskData 是 /hcy/task/get 与异步操作创建接口的数据体。
type taskData struct {
	TaskID   string   `json:"taskId"`
	TaskInfo taskInfo `json:"taskInfo"`
}

type taskInfo struct {
	TaskID   string  `json:"taskId"`
	Status   string  `json:"status"`
	Progress int     `json:"progress"`
	Code     *string `json:"code"`
	Message  *string `json:"message"`
}

// ---------- 请求体 ----------

type listRequest struct {
	ParentFileID   string   `json:"parentFileId"`
	PageInfo       pageInfo `json:"pageInfo"`
	OrderBy        string   `json:"orderBy"`
	OrderDirection string   `json:"orderDirection"`
	Type           string   `json:"type,omitempty"`
}

type pageInfo struct {
	PageSize       int     `json:"pageSize"`
	NeedTotalCount int     `json:"needTotalCount"`
	PageCursor     *string `json:"pageCursor"`
}

// createFolderRequest 创建目录，其余字段为 null 是服务端期望的形态。
type createFolderRequest struct {
	Name           string  `json:"name"`
	ParentFileID   string  `json:"parentFileId"`
	Type           string  `json:"type"`
	ContentType    *string `json:"contentType"`
	Description    *string `json:"description"`
	FileID         *string `json:"fileId"`
	FileRenameMode *string `json:"fileRenameMode"`
	OwnerID        *string `json:"ownerId"`
	ParentPath     *string `json:"parentPath"`
	TagList        *string `json:"tagList"`
}

// hashCtx 是分片前缀的增量 SHA-256 状态。
type hashCtx struct {
	H          []uint32 `json:"h,omitempty"`
	PartOffset int64    `json:"partOffset"`
}

type partRange struct {
	PartNumber      int     `json:"partNumber"`
	Start           int64   `json:"start"`
	End             int64   `json:"end"`
	PartSize        int64   `json:"partSize"`
	ParallelHashCtx hashCtx `json:"parallelHashCtx"`
}

// createFileRequest 创建文件上传会话。
type createFileRequest struct {
	ContentType          string      `json:"contentType"`
	ContentHash          string      `json:"contentHash"`
	ContentHashAlgorithm string      `json:"contentHashAlgorithm"`
	FileRenameMode       string      `json:"fileRenameMode"`
	Name                 string      `json:"name"`
	ParentFileID         string      `json:"parentFileId"`
	ParallelUpload       bool        `json:"parallelUpload"`
	Size                 int64       `json:"size"`
	Type                 string      `json:"type"`
	PartInfos            []partRange `json:"partInfos"`
}

// completeRequest 结束上传会话。
type completeRequest struct {
	ContentHash          string `json:"contentHash"`
	ContentHashAlgorithm string `json:"contentHashAlgorithm"`
	FileID               string `json:"fileId"`
	UploadID             string `json:"uploadId"`
}

// downloadRequest 申请下载地址。
type downloadRequest struct {
	FileID   string `json:"fileId"`
	FileName string `json:"fileName"`
}

// renameRequest 重命名。
type renameRequest struct {
	Description    *string `json:"description"`
	FileID         string  `json:"fileId"`
	FileRenameMode string  `json:"fileRenameMode"`
	Name           string  `json:"name"`
}

// moveRequest 批量移动。
type moveRequest struct {
	FileIDs        []string `json:"fileIds"`
	ToParentFileID string   `json:"toParentFileId"`
}

// trashRequest 批量移入回收站。
type trashRequest struct {
	FileIDs []string `json:"fileIds"`
}

// taskRequest 轮询异步任务。
type taskRequest struct {
	TaskID string `json:"taskId"`
}

// apiError 表示服务端返回的业务错误。
type apiError struct {
	Code    string
	Message string
}

func (e *apiError) Error() string {
	return "139 api error " + e.Code + ": " + e.Message
}
