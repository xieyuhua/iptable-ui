package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Account 是持久化的账号信息。密码只存盐 + hash，不存明文。
type Account struct {
	Username  string    `json:"username"`
	Salt      string    `json:"salt"`
	Hash      string    `json:"hash"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Store 负责账号文件的读写；初始化时若无账号则随机生成密码并打印。
type Store struct {
	Path string
	mu   sync.RWMutex
	acc  Account
}

// ErrInvalidCredentials 表示用户名或密码错误。
var ErrInvalidCredentials = errors.New("用户名或密码错误")

// Open 加载账号文件；文件不存在时创建默认账号。
// 若未通过环境变量指定密码，则随机生成并在 stdout 打印一次。
// envUser/envPass 为空表示未指定。
func Open(path, envUser, envPass string) (*Store, string, error) {
	s := &Store{Path: path}
	data, err := os.ReadFile(path)
	if err == nil {
		var acc Account
		if err := json.Unmarshal(data, &acc); err != nil {
			return nil, "", fmt.Errorf("解析账号文件失败: %w", err)
		}
		if acc.Username == "" {
			return nil, "", fmt.Errorf("账号文件缺少用户名: %s", path)
		}
		s.acc = acc
		return s, "", nil
	}
	if !os.IsNotExist(err) {
		return nil, "", err
	}

	// 首次初始化
	user := envUser
	if user == "" {
		user = "admin"
	}
	pass := envPass
	generated := ""
	if pass == "" {
		pass = randomPassword(16)
		generated = pass
	}
	if err := s.set(user, pass); err != nil {
		return nil, "", err
	}
	return s, generated, nil
}

// Verify 校验用户名和密码。
func (s *Store) Verify(username, password string) error {
	s.mu.RLock()
	acc := s.acc
	s.mu.RUnlock()

	if subtle.ConstantTimeCompare([]byte(username), []byte(acc.Username)) != 1 {
		return ErrInvalidCredentials
	}
	if subtle.ConstantTimeCompare([]byte(hash(password, acc.Salt)), []byte(acc.Hash)) != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

// Username 返回当前用户名。
func (s *Store) Username() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.acc.Username
}

// Update 修改用户名或密码。password 为空表示只改用户名（保留原密码）。
func (s *Store) Update(username, password string) error {
	if strings.TrimSpace(username) == "" {
		return fmt.Errorf("用户名不能为空")
	}
	if password != "" && len(password) < 6 {
		return fmt.Errorf("密码至少 6 位")
	}
	return s.set(username, password)
}

// set 写入账号。password 为空时保留原盐与哈希（只改用户名，绝不清空密码）。
func (s *Store) set(username, password string) error {
	s.mu.RLock()
	old := s.acc
	s.mu.RUnlock()

	salt := old.Salt
	var h string
	if password == "" {
		// 保留原密码；若原账号不存在（首次初始化传入空密码）则拒绝，避免产生空密码账号。
		if old.Salt == "" || old.Hash == "" {
			return fmt.Errorf("密码不能为空")
		}
		h = old.Hash
	} else {
		salt = randomHex(16)
		h = hash(password, salt)
	}

	acc := Account{
		Username:  username,
		Salt:      salt,
		Hash:      h,
		UpdatedAt: time.Now().UTC(),
	}
	data, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(s.Path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	s.acc = acc
	s.mu.Unlock()
	return nil
}

func hash(password, salt string) string {
	sum := sha256.Sum256([]byte(salt + ":" + password))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

// randomPassword 生成不含易混淆字符的随机密码。
func randomPassword(n int) string {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out)
}

// RandomToken 生成会话令牌。
func RandomToken() string { return randomHex(32) }
