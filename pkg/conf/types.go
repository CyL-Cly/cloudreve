package conf

import "github.com/cloudreve/Cloudreve/v4/pkg/util"

type DBType string

var (
	SQLiteDB   DBType = "sqlite"
	SQLite3DB  DBType = "sqlite3"
	MySqlDB    DBType = "mysql"
	MsSqlDB    DBType = "mssql"
	PostgresDB DBType = "postgres"
	MariaDB    DBType = "mariadb"
)

// Database 数据库
type Database struct {
	Type        DBType
	User        string
	Password    string
	Host        string
	Name        string
	TablePrefix string
	DBFile      string
	Port        int
	Charset     string
	UnixSocket  bool
	// 允许直接使用DATABASE_URL来配置数据库连接
	DatabaseURL string
	// SSLMode 允许使用SSL连接数据库, 用户可以在sslmode string中添加证书等配置
	SSLMode string
}

type SysMode string

var (
	MasterMode SysMode = "master"
	SlaveMode  SysMode = "slave"
)

// System 系统通用配置
type System struct {
	Mode          SysMode `validate:"eq=master|eq=slave"`
	Listen        string  `validate:"required"`
	Debug         bool
	SessionSecret string
	HashIDSalt    string // deprecated
	GracePeriod   int    `validate:"gte=0"`
	ProxyHeader   string
	LogLevel      string `validate:"oneof=debug info warning error"`
	Pprof         string // Address to listen for pprof, e.g. "localhost:6060". Empty to disable.
}

type SSL struct {
	CertPath string `validate:"omitempty,required"`
	KeyPath  string `validate:"omitempty,required"`
	Listen   string `validate:"required"`
}

type Unix struct {
	Listen string
	Perm   uint32
}

// Sso 第三方单点登录配置（OAuth2 Authorization Code + PKCE）
type Sso struct {
	// Enabled 是否启用，未启用时相关路由与登录入口均不可见
	Enabled bool
	// Issuer IdP 根地址，如 https://u.dagongren.tech
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL 回调地址，留空时使用 {SiteURL}/api/v4/session/sso/callback
	RedirectURL string
	// ButtonText 登录页按钮文案，留空时使用 "SSO"
	ButtonText string
	// AutoRegister 首次登录时是否自动创建本地账号
	AutoRegister bool `validate:"omitempty"`
	// GroupID 自动创建账号时使用的用户组，0 表示使用站点默认用户组
	GroupID int `validate:"gte=0"`
	// EmailDomain 自动创建账号时使用的邮箱域名（IdP UserID 作为邮箱前缀）
	EmailDomain string
	// Scope 可选，附加到 authorize URL
	Scope string
}

// Slave 作为slave存储端配置
type Slave struct {
	Secret          string `validate:"omitempty,gte=64"`
	CallbackTimeout int    `validate:"omitempty,gte=1"`
	SignatureTTL    int    `validate:"omitempty,gte=1"`
}

// Redis 配置
type Redis struct {
	Network       string
	Server        string
	User          string
	Password      string
	DB            string
	UseTLS        bool
	TLSSkipVerify bool
}

// 跨域配置
type Cors struct {
	AllowOrigins     []string
	AllowMethods     []string
	AllowHeaders     []string
	AllowCredentials bool
	ExposeHeaders    []string
	SameSite         string
	Secure           bool
}

// RedisConfig Redis服务器配置
var RedisConfig = &Redis{
	Network:  "tcp",
	Server:   "",
	Password: "",
	DB:       "0",
	UseTLS:   false,
	// SECURITY: verify the Redis server certificate by default. Disabling it
	// silently turns TLS into an unauthenticated, MITM-able channel that still
	// looks encrypted in the config.
	TLSSkipVerify: false,
}

// DatabaseConfig 数据库配置
var DatabaseConfig = &Database{
	Charset:     "utf8mb4",
	DBFile:      util.DataPath("cloudreve.db"),
	Port:        3306,
	UnixSocket:  false,
	DatabaseURL: "",
}

// SystemConfig 系统公用配置
var SystemConfig = &System{
	Debug:       false,
	Mode:        MasterMode,
	Listen:      ":5212",
	ProxyHeader: "",
	LogLevel:    "info",
}

// CORSConfig 跨域配置
var CORSConfig = &Cors{
	AllowOrigins:     []string{"UNSET"},
	AllowMethods:     []string{"PUT", "POST", "GET", "OPTIONS"},
	AllowHeaders:     []string{"Cookie", "X-Cr-Policy", "Authorization", "Content-Length", "Content-Type", "X-Cr-Path", "X-Cr-FileName"},
	AllowCredentials: false,
	ExposeHeaders:    nil,
	SameSite:         "Default",
	Secure:           false,
}

// SlaveConfig 从机配置
var SlaveConfig = &Slave{
	CallbackTimeout: 20,
	SignatureTTL:    600,
}

var SSLConfig = &SSL{
	Listen:   ":443",
	CertPath: "",
	KeyPath:  "",
}

var UnixConfig = &Unix{
	Listen: "",
}

// SsoConfig 单点登录默认配置
var SsoConfig = &Sso{
	Enabled:      false,
	AutoRegister: true,
	GroupID:      0,
	EmailDomain:  "sso.local",
	ButtonText:   "SSO",
}

var OptionOverwrite = map[string]interface{}{}
