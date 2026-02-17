// Package main is the entry point for the AEGIS Policy Synthesizer.
//
// The synthesizer consumes behavioral profiles from the eBPF profiler
// and generates Kubernetes security policies: Tetragon TracingPolicies,
// NetworkPolicies, CiliumNetworkPolicies, seccomp profiles, and
// AppArmor profiles.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aegis-security/aegis/synthesizer/internal/api"
	"github.com/aegis-security/aegis/synthesizer/internal/generator"
)

func main() {
	var (
		listenAddr    = flag.String("listen", ":8080", "HTTP API listen address")
		grpcAddr      = flag.String("grpc", ":50051", "gRPC listen address")
		claudeAPIKey  = flag.String("claude-api-key", os.Getenv("CLAUDE_API_KEY"), "Anthropic Claude API key")
		verifierPath  = flag.String("verifier-path", "./internal/verifier", "Path to Z3 verifier scripts")
		outputDir     = flag.String("output-dir", "./output", "Directory for generated policies")
		logLevel      = flag.String("log-level", "info", "Log level (debug, info, warn, error)")
	)
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Printf("AEGIS Synthesizer starting (listen=%s, grpc=%s)", *listenAddr, *grpcAddr)

	// Create output directory
	if err := os.MkdirAll(*outputDir, 0755); err != nil {
		log.Fatalf("Failed to create output directory: %v", err)
	}

	// Initialize the policy generator pipeline
	pipeline := generator.NewPipeline(generator.PipelineConfig{
		ClaudeAPIKey: *claudeAPIKey,
		VerifierPath: *verifierPath,
		OutputDir:    *outputDir,
		LogLevel:     *logLevel,
	})

	// Start the HTTP API server
	srv := api.NewServer(pipeline, *listenAddr)

	// Graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("Shutdown signal received")
		cancel()

		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		srv.Shutdown(shutdownCtx)
	}()

	log.Printf("HTTP API listening on %s", *listenAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("HTTP server error: %v", err)
	}

	_ = fmt.Sprintf("using %s %s %s", *claudeAPIKey, *verifierPath, *grpcAddr)
	log.Println("AEGIS Synthesizer stopped")
}
