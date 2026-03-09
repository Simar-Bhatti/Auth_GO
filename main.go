package main

import (
	"context"
	"log"
	"net/http"
	"os"

	"auth-api/db"
	"auth-api/handlers"
	"github.com/joho/godotenv"
)

func main() {
	_ = godotenv.Load()

	conn, err := db.Connect()
	if err != nil {
		log.Fatalf("db connection failed: %v", err)
	}
	defer conn.Close(context.Background())

	if err := db.EnsureSchema(conn); err != nil {
		log.Fatalf("schema setup failed: %v", err)
	}

	authHandler, err := handlers.NewAuthHandler(conn)
	if err != nil {
		log.Fatalf("handler setup failed: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", authHandler.Home)
	mux.HandleFunc("/signup", authHandler.Signup)
	mux.HandleFunc("/login", authHandler.Login)
	mux.HandleFunc("/logout", authHandler.Logout)

	addr := os.Getenv("APP_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	log.Printf("server listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("server failed: %v", err)
	}
}
