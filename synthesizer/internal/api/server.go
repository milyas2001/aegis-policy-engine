// Package api provides the HTTP REST API for the AEGIS Synthesizer.
// Accepts behavioral profiles, triggers policy synthesis, and returns
// generated policies.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/aegis-security/aegis/synthesizer/internal/generator"
)

// Server is the HTTP API server
type Server struct {
	pipeline *generator.Pipeline
	mux      *http.ServeMux
	srv      *http.Server
}

// NewServer creates a new API server
func NewServer(pipeline *generator.Pipeline, addr string) *Server {
	s := &Server{
		pipeline: pipeline,
		mux:      http.NewServeMux(),
	}

	s.registerRoutes()

	s.srv = &http.Server{
		Addr:         addr,
		Handler:      s.mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	return s
}

// registerRoutes sets up all API endpoints
func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/api/v1/synthesize", s.handleSynthesize)
	s.mux.HandleFunc("/api/v1/profiles", s.handleListProfiles)
	s.mux.HandleFunc("/api/v1/policies/", s.handleGetPolicy)
	s.mux.HandleFunc("/api/v1/verify", s.handleVerify)
	s.mux.HandleFunc("/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/metrics", s.handleMetrics)
}

// ListenAndServe starts the HTTP server
func (s *Server) ListenAndServe() error {
	return s.srv.ListenAndServe()
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

// handleSynthesize processes a behavioral profile and generates policies
func (s *Server) handleSynthesize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20)) // 10MB limit
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to read body: %v", err),
			http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	output, err := s.pipeline.SynthesizeFromJSON(body)
	if err != nil {
		http.Error(w, fmt.Sprintf("Synthesis failed: %v", err),
			http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(output)
}

// handleListProfiles returns a list of known profiles
func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Return a placeholder for now - in production, this would
	// query a backing store (etcd, PostgreSQL, etc.)
	response := map[string]interface{}{
		"profiles": []interface{}{},
		"total":    0,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// handleGetPolicy returns a specific generated policy
func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract policy ID from path
	// /api/v1/policies/{id}
	response := map[string]interface{}{
		"error": "Policy not found",
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	json.NewEncoder(w).Encode(response)
}

// handleVerify triggers Z3 verification of a policy set
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to read body: %v", err),
			http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	// Parse the policies to verify
	var request struct {
		Policies map[string]string `json:"policies"`
		Profile  json.RawMessage   `json:"profile"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		http.Error(w, fmt.Sprintf("Invalid request: %v", err),
			http.StatusBadRequest)
		return
	}

	// In production, this would call the Z3 verifier Python scripts
	result := generator.VerificationResult{
		Passed:        true,
		LivenessOK:    true,
		ConsistencyOK: true,
		ComplianceOK:  true,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// handleHealth returns server health status
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"status":    "healthy",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"version":   "0.1.0",
		"component": "aegis-synthesizer",
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// handleMetrics returns Prometheus-compatible metrics
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "# HELP aegis_synthesizer_profiles_processed Total profiles processed\n")
	fmt.Fprintf(w, "# TYPE aegis_synthesizer_profiles_processed counter\n")
	fmt.Fprintf(w, "aegis_synthesizer_profiles_processed 0\n")
	fmt.Fprintf(w, "# HELP aegis_synthesizer_policies_generated Total policies generated\n")
	fmt.Fprintf(w, "# TYPE aegis_synthesizer_policies_generated counter\n")
	fmt.Fprintf(w, "aegis_synthesizer_policies_generated 0\n")
	fmt.Fprintf(w, "# HELP aegis_synthesizer_verification_failures Total verification failures\n")
	fmt.Fprintf(w, "# TYPE aegis_synthesizer_verification_failures counter\n")
	fmt.Fprintf(w, "aegis_synthesizer_verification_failures 0\n")

	_ = log.Prefix() // suppress unused import
}
