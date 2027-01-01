package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"os"

	openai "github.com/sashabaranov/go-openai"
	"github.com/stripe/stripe-go/v81"
	"github.com/stripe/stripe-go/v81/paymentintent"
	"github.com/stripe/stripe-go/v81/webhook"
)

type app struct{ db *sql.DB }
type userKey struct{}

const dynamicPath = "/dynamic"

/* mux.HandleFunc("GET /commented-out", a.health) */
var docs = `mux.HandleFunc("GET /in-raw-string", a.health)`

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	// mux.HandleFunc("GET /line-comment", a.health)
	mux.HandleFunc("GET /health", a.health) // @route
	mux.HandleFunc("POST /api/billing/charge", a.charge) // @route
	mux.Handle("POST /api/billing/topup", a.requireAuth(http.HandlerFunc(a.topup))) // @route
	mux.HandleFunc("POST /webhooks/stripe-unsigned", a.stripeUnsigned) // @route
	mux.HandleFunc("POST /webhooks/stripe", a.stripeSigned) // @route
	mux.Handle("GET /api/orders/{id}", a.requireAuth(http.HandlerFunc(a.getOrder))) // @route
	mux.Handle("GET /api/orders/{id}/mine", a.requireAuth(http.HandlerFunc(a.getMyOrder))) // @route
	mux.HandleFunc("POST /api/ask", a.ask) // @route
	mux.HandleFunc("/api/legacy", a.legacy) // @route
	mux.HandleFunc("/api/anything", a.anything) // @route
	mux.HandleFunc("HEAD /api/ping", a.health) // @route
	mux.HandleFunc(dynamicPath, a.health) // @route
	admin := http.NewServeMux()
	admin.HandleFunc("DELETE /users/{id}", a.deleteUser) // @route
	mux.Handle("/admin/", http.StripPrefix("/admin", admin))
	return mux
}

func main() {
	db, _ := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	a := &app{db: db}
	http.ListenAndServe(":8080", a.routes())
}

func (a *app) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyToken(r.Header.Get("Authorization")); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func userFromContext(ctx context.Context) string {
	v, _ := ctx.Value(userKey{}).(string)
	return v
}

func (a *app) health(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("ok"))
}

func (a *app) charge(w http.ResponseWriter, r *http.Request) {
	var in struct{ Amount int64 }
	json.NewDecoder(r.Body).Decode(&in)
	pi, _ := paymentintent.New(&stripe.PaymentIntentParams{Amount: stripe.Int64(in.Amount), Currency: stripe.String("usd")})
	json.NewEncoder(w).Encode(pi)
}

type topupInput struct{ Amount int64 }

func (t topupInput) Validate() error { return nil }

func (a *app) topup(w http.ResponseWriter, r *http.Request) {
	var in topupInput
	json.NewDecoder(r.Body).Decode(&in)
	if err := in.Validate(); err != nil {
		http.Error(w, "bad input", http.StatusBadRequest)
		return
	}
	params := &stripe.PaymentIntentParams{Amount: stripe.Int64(in.Amount), Currency: stripe.String("usd")}
	params.SetIdempotencyKey(r.Header.Get("Idempotency-Key"))
	pi, _ := paymentintent.New(params)
	json.NewEncoder(w).Encode(pi)
}

func (a *app) stripeUnsigned(w http.ResponseWriter, r *http.Request) {
	var ev stripe.Event
	json.NewDecoder(r.Body).Decode(&ev)
	a.db.Exec("UPDATE invoices SET paid = true WHERE stripe_id = $1", ev.ID)
	w.WriteHeader(http.StatusOK)
}

func (a *app) stripeSigned(w http.ResponseWriter, r *http.Request) {
	payload, _ := io.ReadAll(r.Body)
	ev, err := webhook.ConstructEvent(payload, r.Header.Get("Stripe-Signature"), os.Getenv("STRIPE_WEBHOOK_SECRET"))
	if err != nil {
		http.Error(w, "bad signature", http.StatusBadRequest)
		return
	}
	a.db.Exec("INSERT INTO processed_events (id) VALUES ($1) ON CONFLICT DO NOTHING", ev.ID)
	w.WriteHeader(http.StatusOK)
}

func (a *app) getOrder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var total int64
	a.db.QueryRow("SELECT total FROM orders WHERE id = $1", id).Scan(&total)
	json.NewEncoder(w).Encode(total)
}

func (a *app) getMyOrder(w http.ResponseWriter, r *http.Request) {
	uid := userFromContext(r.Context())
	id := r.PathValue("id")
	var total int64
	a.db.QueryRow("SELECT total FROM orders WHERE id = $1 AND user_id = $2", id, uid).Scan(&total)
	json.NewEncoder(w).Encode(total)
}

func (a *app) ask(w http.ResponseWriter, r *http.Request) {
	client := openai.NewClient(os.Getenv("OPENAI_API_KEY"))
	resp, _ := client.CreateChatCompletion(r.Context(), openai.ChatCompletionRequest{Model: openai.GPT4o})
	json.NewEncoder(w).Encode(resp)
}

func (a *app) legacy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Write([]byte("ok"))
}

func (a *app) anything(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("any method"))
}

func (a *app) deleteUser(w http.ResponseWriter, r *http.Request) {
	a.db.Exec("DELETE FROM users WHERE id = $1", r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}

func verifyToken(tok string) (string, error) { return jwtSubject(tok, os.Getenv("JWT_KEY")) }
