package handlers

import (
	"auth-api/models"
	"errors"
	"html/template"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/gorilla/sessions"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

const sessionName = "auth_session"

type AuthHandler struct {
	db        *pgx.Conn
	store     *sessions.CookieStore
	templates *template.Template
}

type templateData struct {
	Title   string
	Message string
	Email   string
	User    *models.User
}

func NewAuthHandler(conn *pgx.Conn) (*AuthHandler, error) {
	secret := os.Getenv("SESSION_SECRET")
	if secret == "" {
		secret = "change-this-secret-in-production"
	}

	tpls, err := template.ParseFiles(
		"templates/login.html",
		"templates/signup.html",
		"templates/home.html",
	)
	if err != nil {
		return nil, err
	}

	store := sessions.NewCookieStore([]byte(secret))
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   7 * 24 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}

	return &AuthHandler{
		db:        conn,
		store:     store,
		templates: tpls,
	}, nil
}

func (h *AuthHandler) Home(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	user, _ := h.currentUser(r)
	if err := h.templates.ExecuteTemplate(w, "home.html", templateData{Title: "Home", User: user}); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

func (h *AuthHandler) Signup(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		_ = h.templates.ExecuteTemplate(w, "signup.html", templateData{Title: "Create Account"})
	case http.MethodPost:
		h.handleSignupPost(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		_ = h.templates.ExecuteTemplate(w, "login.html", templateData{Title: "Login"})
	case http.MethodPost:
		h.handleLoginPost(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	session, err := h.store.Get(r, sessionName)
	if err == nil {
		session.Values["user_id"] = nil
		session.Options.MaxAge = -1
		_ = session.Save(r, w)
	}

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *AuthHandler) handleSignupPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderSignupWithError(w, "invalid form input", "")
		return
	}

	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	if email == "" || password == "" {
		h.renderSignupWithError(w, "email and password are required", email)
		return
	}
	if len(password) < 8 {
		h.renderSignupWithError(w, "password must be at least 8 characters", email)
		return
	}

	hashBytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		h.renderSignupWithError(w, "could not create account", email)
		return
	}

	err = models.CreateUser(h.db, email, string(hashBytes))
	if err != nil {
		if errors.Is(err, models.ErrEmailExists) {
			h.renderSignupWithError(w, "email already registered", email)
			return
		}
		h.renderSignupWithError(w, "could not create account", email)
		return
	}

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *AuthHandler) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderLoginWithError(w, "invalid form input", "")
		return
	}

	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	if email == "" || password == "" {
		h.renderLoginWithError(w, "email and password are required", email)
		return
	}

	user, err := models.FindUserByEmail(h.db, email)
	if err != nil {
		h.renderLoginWithError(w, "invalid credentials", email)
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		h.renderLoginWithError(w, "invalid credentials", email)
		return
	}

	session, err := h.store.Get(r, sessionName)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	session.Values["user_id"] = user.ID
	if err := session.Save(r, w); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *AuthHandler) currentUser(r *http.Request) (*models.User, error) {
	session, err := h.store.Get(r, sessionName)
	if err != nil {
		return nil, err
	}

	rawID := session.Values["user_id"]
	if rawID == nil {
		return nil, errors.New("not authenticated")
	}

	userID, err := toInt64(rawID)
	if err != nil {
		return nil, err
	}

	return models.FindUserByID(h.db, userID)
}

func toInt64(v any) (int64, error) {
	switch n := v.(type) {
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case int32:
		return int64(n), nil
	case float64:
		return int64(n), nil
	case string:
		return strconv.ParseInt(n, 10, 64)
	default:
		return 0, errors.New("invalid user id")
	}
}

func (h *AuthHandler) renderSignupWithError(w http.ResponseWriter, message, email string) {
	w.WriteHeader(http.StatusBadRequest)
	_ = h.templates.ExecuteTemplate(w, "signup.html", templateData{
		Title:   "Create Account",
		Message: message,
		Email:   email,
	})
}

func (h *AuthHandler) renderLoginWithError(w http.ResponseWriter, message, email string) {
	w.WriteHeader(http.StatusUnauthorized)
	_ = h.templates.ExecuteTemplate(w, "login.html", templateData{
		Title:   "Login",
		Message: message,
		Email:   email,
	})
}
