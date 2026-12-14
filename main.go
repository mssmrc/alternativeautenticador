package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

const appName = "Autenticador"

type App struct {
	mu       sync.Mutex
	path     string
	vf       *vaultFile
	key      []byte
	data     *vaultData
	lastSeen time.Time
	autoLock time.Duration
	quit     chan struct{}
	quitOnce sync.Once
}

func dataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, appName)
	}
	return "."
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *App) exists() bool {
	_, err := os.Stat(a.path)
	return err == nil
}

func (a *App) unlocked() bool { return a.data != nil }

func (a *App) lockLocked() {
	for i := range a.key {
		a.key[i] = 0
	}
	a.key, a.data, a.vf = nil, nil, nil
}

func (a *App) save() error {
	if err := seal(a.key, a.vf, a.data); err != nil {
		return err
	}
	return writeVaultFile(a.path, a.vf)
}

type addResult struct {
	Added   []string `json:"added"`
	Dupes   []string `json:"dupes"`
	Skipped []string `json:"skipped"`
	Notes   []string `json:"notes"`
}

func label(ac *Account) string {
	if ac.Issuer != "" && ac.Name != "" {
		return ac.Issuer + " (" + ac.Name + ")"
	}
	return ac.Issuer + ac.Name
}

func (a *App) addAccounts(list []*Account, res *addResult) {
	for _, ac := range list {
		dup := false
		for _, ex := range a.data.Accounts {
			if ex.Secret == ac.Secret {
				dup = true
				break
			}
		}
		if dup {
			res.Dupes = append(res.Dupes, label(ac))
			continue
		}
		ac.ID = newID()
		ac.Created = time.Now().Unix()
		a.data.Accounts = append(a.data.Accounts, ac)
		res.Added = append(res.Added, label(ac))
	}
}

// importText handles any mix of otpauth:// and otpauth-migration:// links.
func (a *App) importText(text string, res *addResult) {
	var list []*Account
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ' ' || r == '\t' }) {
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "otpauth-migration://"):
			m, err := parseMigration(line)
			if err != nil {
				res.Skipped = append(res.Skipped, err.Error())
				continue
			}
			list = append(list, m.Accounts...)
			res.Skipped = append(res.Skipped, m.Skipped...)
			if m.BatchSize > 1 {
				res.Notes = append(res.Notes, fmt.Sprintf("Este era o QR %d de %d da exportação do Google. Importe os outros também.", m.BatchIndex+1, m.BatchSize))
			}
		case strings.HasPrefix(lower, "otpauth://"):
			ac, err := parseOtpauth(line)
			if err != nil {
				res.Skipped = append(res.Skipped, err.Error())
				continue
			}
			list = append(list, ac)
		default:
			res.Skipped = append(res.Skipped, "texto não reconhecido: "+truncate(line, 40))
		}
	}
	a.addAccounts(list, res)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

type codeView struct {
	ID        string `json:"id"`
	Issuer    string `json:"issuer"`
	Name      string `json:"name"`
	Code      string `json:"code"`
	Remaining int    `json:"remaining"`
	Period    int    `json:"period"`
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(uiHTML)
	})

	api := func(path string, h func(r *http.Request) (any, error), needUnlock bool) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if path != "/api/codes" && path != "/api/state" {
				a.lastSeen = time.Now()
			}
			w.Header().Set("Content-Type", "application/json")
			if needUnlock && !a.unlocked() {
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]string{"error": "locked"})
				return
			}
			out, err := h(r)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			if out == nil {
				out = map[string]bool{"ok": true}
			}
			json.NewEncoder(w).Encode(out)
		})
	}
	readJSON := func(r *http.Request, v any) error {
		return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v)
	}

	api("/api/state", func(r *http.Request) (any, error) {
		return map[string]any{"exists": a.exists(), "unlocked": a.unlocked(), "path": a.path}, nil
	}, false)

	api("/api/create", func(r *http.Request) (any, error) {
		var in struct{ Password string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		if a.exists() {
			return nil, errors.New("o cofre já existe")
		}
		if len(in.Password) < 8 {
			return nil, errors.New("use uma senha com pelo menos 8 caracteres")
		}
		vf, err := newVaultParams()
		if err != nil {
			return nil, err
		}
		a.vf, a.key, a.data = vf, deriveKey(in.Password, vf), &vaultData{}
		return nil, a.save()
	}, false)

	api("/api/unlock", func(r *http.Request) (any, error) {
		var in struct{ Password string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		vf, err := readVaultFile(a.path)
		if err != nil {
			return nil, err
		}
		key := deriveKey(in.Password, vf)
		d, err := open(key, vf)
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			return nil, err
		}
		a.vf, a.key, a.data = vf, key, d
		a.lastSeen = time.Now()
		return nil, nil
	}, false)

	api("/api/ping", func(r *http.Request) (any, error) { return nil, nil }, false)

	api("/api/lock", func(r *http.Request) (any, error) {
		a.lockLocked()
		return nil, nil
	}, false)

	api("/api/codes", func(r *http.Request) (any, error) {
		now := time.Now()
		out := make([]codeView, 0, len(a.data.Accounts))
		for _, ac := range a.data.Accounts {
			c, rem := ac.TOTP(now)
			out = append(out, codeView{ac.ID, ac.Issuer, ac.Name, c, rem, ac.Period})
		}
		sort.SliceStable(out, func(i, j int) bool {
			return strings.ToLower(out[i].Issuer+out[i].Name) < strings.ToLower(out[j].Issuer+out[j].Name)
		})
		return out, nil
	}, true)

	api("/api/add", func(r *http.Request) (any, error) {
		var ac Account
		if err := readJSON(r, &ac); err != nil {
			return nil, err
		}
		if err := ac.validate(); err != nil {
			return nil, err
		}
		res := &addResult{}
		a.addAccounts([]*Account{&ac}, res)
		return res, a.save()
	}, true)

	api("/api/import-text", func(r *http.Request) (any, error) {
		var in struct{ Text string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		res := &addResult{}
		a.importText(in.Text, res)
		if len(res.Added) == 0 {
			return res, nil
		}
		return res, a.save()
	}, true)

	api("/api/import-image", func(r *http.Request) (any, error) {
		r.Body = http.MaxBytesReader(nil, r.Body, 40<<20)
		texts, err := decodeQRImage(r.Body)
		if err != nil {
			return nil, err
		}
		res := &addResult{}
		a.importText(strings.Join(texts, "\n"), res)
		if len(res.Added) == 0 {
			return res, nil
		}
		return res, a.save()
	}, true)

	api("/api/update", func(r *http.Request) (any, error) {
		var in struct{ ID, Issuer, Name string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		for _, ac := range a.data.Accounts {
			if ac.ID == in.ID {
				ac.Issuer, ac.Name = strings.TrimSpace(in.Issuer), strings.TrimSpace(in.Name)
				return nil, a.save()
			}
		}
		return nil, errors.New("conta não encontrada")
	}, true)

	api("/api/delete", func(r *http.Request) (any, error) {
		var in struct{ ID string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		for i, ac := range a.data.Accounts {
			if ac.ID == in.ID {
				a.data.Accounts = append(a.data.Accounts[:i], a.data.Accounts[i+1:]...)
				return nil, a.save()
			}
		}
		return nil, errors.New("conta não encontrada")
	}, true)

	api("/api/change-password", func(r *http.Request) (any, error) {
		var in struct{ Old, New string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		if _, err := open(deriveKey(in.Old, a.vf), a.vf); err != nil {
			return nil, errors.New("senha atual incorreta")
		}
		if len(in.New) < 8 {
			return nil, errors.New("use uma senha com pelo menos 8 caracteres")
		}
		vf, err := newVaultParams()
		if err != nil {
			return nil, err
		}
		a.vf, a.key = vf, deriveKey(in.New, vf)
		return nil, a.save()
	}, true)

	api("/api/export", func(r *http.Request) (any, error) {
		var in struct{ Password string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		if _, err := open(deriveKey(in.Password, a.vf), a.vf); err != nil {
			return nil, errors.New("senha incorreta")
		}
		var lines []string
		for _, ac := range a.data.Accounts {
			lines = append(lines, otpauthURI(ac))
		}
		return map[string]string{"text": strings.Join(lines, "\n")}, nil
	}, true)

	api("/api/quit", func(r *http.Request) (any, error) {
		a.lockLocked()
		go func() {
			time.Sleep(200 * time.Millisecond)
			a.quitOnce.Do(func() { close(a.quit) })
		}()
		return nil, nil
	}, false)

	return mux
}

func otpauthURI(ac *Account) string {
	lbl := ac.Name
	if ac.Issuer != "" {
		lbl = ac.Issuer + ":" + ac.Name
	}
	q := fmt.Sprintf("secret=%s&algorithm=%s&digits=%d&period=%d", ac.Secret, ac.Algo, ac.Digits, ac.Period)
	if ac.Issuer != "" {
		q += "&issuer=" + urlEscape(ac.Issuer)
	}
	return "otpauth://totp/" + urlEscape(lbl) + "?" + q
}

func urlEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("-_.~:@", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// guard only accepts requests addressed to our own loopback host:port and
// carrying the per-run secret token, so other programs and web pages cannot
// talk to the app.
func guard(host, token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ok := false
		if c, err := r.Cookie("t"); err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(token)) == 1 {
			ok = true
		}
		if r.URL.Path == "/" && subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(token)) == 1 {
			http.SetCookie(w, &http.Cookie{Name: "t", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			ok = true
		}
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("X-App") != "1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:")
		next.ServeHTTP(w, r)
	})
}

func main() {
	app := &App{path: filepath.Join(dataDir(), "cofre.json"), quit: make(chan struct{}), autoLock: 5 * time.Minute}
	if len(os.Args) > 1 && os.Args[1] != "" && !strings.HasPrefix(os.Args[1], "-") {
		app.path = os.Args[1]
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(err)
	}
	host := ln.Addr().String()
	tb := make([]byte, 24)
	rand.Read(tb)
	token := hex.EncodeToString(tb)

	srv := &http.Server{Handler: guard(host, token, app.routes()), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)

	// Auto-lock when idle.
	go func() {
		for range time.Tick(15 * time.Second) {
			app.mu.Lock()
			if app.unlocked() && time.Since(app.lastSeen) > app.autoLock {
				app.lockLocked()
			}
			app.mu.Unlock()
		}
	}()

	url := "http://" + host + "/?t=" + token
	runUI(url, app.quit)

	app.mu.Lock()
	app.lockLocked()
	app.mu.Unlock()
}

func fatal(err error) {
	log.Println(err)
	showError(err.Error())
	os.Exit(1)
}
