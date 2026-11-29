// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// The telemetry advisor receives a sampled copy of the logs and traces of the OpenTelemetry
// collectors that a TelemetryAdvisor selects. The operator runs it, one Deployment per
// TelemetryAdvisor, and the collectors' tap sends to it over OTLP/gRPC.
//
// It keeps a window of what it receives from each collector. First after --first-analysis, then
// every --interval, it analyzes each collector's window, proves a candidate TelemetryPolicy for
// each finding by replaying it, and publishes the proven ones as TelemetryRecommendations.
package main

import (
	"context"
	"errors"
	goflag "flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"github.com/spf13/pflag"
	"google.golang.org/grpc"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
)

const (
	// reportInterval is how often the advisor logs what it has received from each collector.
	reportInterval = 10 * time.Second
	// shutdownTimeout bounds how long the advisor waits for in-flight exports when it stops.
	shutdownTimeout = 5 * time.Second
	// defaultFirstAnalysis is how long the advisor receives telemetry before its first analysis.
	defaultFirstAnalysis = 2 * time.Minute
)

// options are the advisor's command-line flags.
type options struct {
	namespace     string
	advisor       string
	listen        string
	interval      time.Duration
	firstAnalysis time.Duration
	kubeconfig    string
	modelKeyFile  string
	zap           zap.Options
}

func main() {
	os.Exit(advisorMain(os.Args[1:]))
}

// advisorMain runs the advisor with the command-line arguments args until it receives SIGTERM or
// SIGINT, and returns its exit code.
func advisorMain(args []string) int {
	opts, err := parseFlags(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	logger := zap.New(zap.UseFlagOptions(&opts.zap))
	// The analysis logs through controller-runtime's logger.
	ctrllog.SetLogger(logger)
	logger.Info("starting the telemetry advisor",
		"namespace", opts.namespace,
		"advisor", opts.advisor,
		"listen", opts.listen,
		"interval", opts.interval.String(),
		"firstAnalysis", opts.firstAnalysis.String(),
		"kubeconfig", opts.kubeconfig,
		// Only whether a key file was given: the advisor never logs the key.
		"modelKeyFile", opts.modelKeyFile != "",
	)
	applyMemoryLimit(logger, os.Getenv, cgroupMemoryFiles, debug.SetMemoryLimit)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, opts, logger); err != nil {
		logger.Error(err, "the telemetry advisor failed")
		return 1
	}
	logger.Info("stopped the telemetry advisor")
	return 0
}

// parseFlags parses the advisor's command-line arguments.
func parseFlags(args []string) (options, error) {
	var opts options
	flags := pflag.NewFlagSet("telemetry-advisor", pflag.ContinueOnError)
	flags.StringVar(&opts.namespace, "namespace", "", "The namespace of the TelemetryAdvisor.")
	flags.StringVar(&opts.advisor, "advisor", "", "The name of the TelemetryAdvisor.")
	flags.StringVar(&opts.listen, "listen", ":4317", "The address on which to receive OTLP over gRPC.")
	flags.DurationVar(&opts.interval, "interval", 10*time.Minute, "How often to analyze the received telemetry.")
	flags.DurationVar(&opts.firstAnalysis, "first-analysis", defaultFirstAnalysis, "How long to receive telemetry before the first analysis.")
	flags.StringVar(&opts.kubeconfig, "kubeconfig", "", "Path to a kubeconfig file, to run the advisor outside a cluster.")
	flags.StringVar(&opts.modelKeyFile, "model-key-file", "", "Path to a file that holds the model API key.")
	zapFlags := goflag.NewFlagSet("zap", goflag.ContinueOnError)
	opts.zap.BindFlags(zapFlags)
	flags.AddGoFlagSet(zapFlags)

	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	switch {
	case opts.namespace == "":
		return options{}, errors.New("--namespace is required")
	case opts.advisor == "":
		return options{}, errors.New("--advisor is required")
	case opts.interval <= 0:
		return options{}, errors.New("--interval must be positive")
	case opts.firstAnalysis < 0:
		return options{}, errors.New("--first-analysis must not be negative")
	}
	return opts, nil
}

// run receives OTLP on opts.listen and runs the analysis passes until ctx is done.
func run(ctx context.Context, opts options, logger logr.Logger) error {
	c, err := newKubeClient(opts.kubeconfig)
	if err != nil {
		return fmt.Errorf("failed to create the Kubernetes client: %w", err)
	}
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", opts.listen)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", opts.listen, err)
	}
	// The store keeps the default window until the first pass reads spec.sampling.window.
	store := intake.NewStore(v1alpha1.AdvisorSampling{}.EffectiveWindow())
	a := newAnalyzer(c, store, opts, logger)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() {
		runLoop(ctx, opts.firstAnalysis, opts.interval, a.pass)
	})
	err = serve(ctx, lis, intake.NewReceiver(store, logger), logger, reportInterval)
	cancel()
	wg.Wait()
	return err
}

// serve receives OTLP on lis into receiver, and logs what each collector has sent every
// reportEvery and once more when it stops. It stops when ctx is done, and returns nil then.
func serve(ctx context.Context, lis net.Listener, receiver *intake.Receiver, logger logr.Logger, reportEvery time.Duration) error {
	server := grpc.NewServer()
	receiver.Register(server)
	served := make(chan error, 1)
	go func() {
		served <- server.Serve(lis)
	}()
	logger.Info("receiving OTLP over gRPC", "address", lis.Addr().String())

	ticker := time.NewTicker(reportEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			receiver.Report(logger)
		case err := <-served:
			return fmt.Errorf("the OTLP receiver stopped: %w", err)
		case <-ctx.Done():
			stopServer(server)
			receiver.Report(logger)
			return nil
		}
	}
}

// stopServer stops server, letting in-flight exports finish for up to shutdownTimeout.
func stopServer(server *grpc.Server) {
	stopped := make(chan struct{})
	go func() {
		server.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(shutdownTimeout):
		server.Stop()
	}
}
