// Command artex-virtualpatch turns confirmed bypass traffic into WAF virtual
// patches and proves, in shadow mode, that they do not block normal traffic
// before writing them out.
//
// Without -loop it is a single offline round: synthesise, shadow-validate,
// report. With -loop it closes the loop against a live target: a minimal
// virtual-patch gate is put in front of the application, the recorded bypasses
// are replayed through it, and each round derives, validates and activates
// rules until nothing gets through.
//
// With -findings the inputs come from ARTEX itself instead of files: the
// proof/verification traffic bound to those findings becomes the bypass
// samples, their baseline traffic becomes the normal-traffic corpus, and after
// the loop each finding is retested through the gate and reported in the
// verdict vocabulary ARTEX's retester agent uses. Nothing is written back to
// ARTEX.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	artexconfig "github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/findingpatch"
	"github.com/Autumn-27/artex/virtualpatch"
)

type config struct {
	samplesPath string
	corpusPath  string
	outPath     string
	modsecPath  string
	ledgerPath  string
	baseID      int
	minToken    int
	round       int
	reviewer    string
	strict      bool

	loop              bool
	target            string
	gateAddr          string
	maxRounds         int
	serve             bool
	minRouteSamples   int
	refine            bool
	exposeBlockHeader bool
	decoyBundlePath   string
	ruleTTL           time.Duration

	findings   string
	dataDir    string
	retestPath string
}

func main() {
	code, err := run(os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-virtualpatch: %v\n", err)
		os.Exit(2)
	}
	os.Exit(code)
}

func run(args []string, stdout, stderr io.Writer) (int, error) {
	var cfg config
	fs := flag.NewFlagSet("artex-virtualpatch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.samplesPath, "samples", "", "bypass samples: JSON array or JSONL (required unless -findings)")
	fs.StringVar(&cfg.corpusPath, "corpus", "", "normal-traffic corpus: .jsonl or .har (required unless -findings supplies the baseline traffic)")
	fs.StringVar(&cfg.outPath, "out", "", "write the approved rules as JSON to this path")
	fs.StringVar(&cfg.modsecPath, "modsec", "", "write the approved rules as a ModSecurity fragment to this path")
	fs.StringVar(&cfg.ledgerPath, "ledger", "", "append APPROVE/REJECT decisions as JSONL to this path")
	fs.IntVar(&cfg.baseID, "base-id", 100000, "first ModSecurity rule id")
	fs.IntVar(&cfg.minToken, "min-token-len", 4, "reject payload markers shorter than this")
	fs.IntVar(&cfg.round, "round", 1, "round number recorded on the rules (single-round mode)")
	fs.StringVar(&cfg.reviewer, "reviewer", "", "decision reviewer recorded in the ledger (default: shadow-gate)")
	fs.BoolVar(&cfg.strict, "strict", true, "exit 1 when a rule is rejected, the loop does not converge or a finding still reproduces")
	fs.BoolVar(&cfg.loop, "loop", false, "run the full loop against a live target through an in-process gate")
	fs.StringVar(&cfg.target, "target", "", "loop: the protected application, absolute http(s) URL")
	fs.StringVar(&cfg.gateAddr, "gate", "127.0.0.1:0", "loop: address the virtual-patch gate listens on")
	fs.IntVar(&cfg.maxRounds, "max-rounds", 8, "loop: round budget")
	fs.BoolVar(&cfg.serve, "serve", false, "loop: keep the gate running with the final rules until interrupted")
	fs.IntVar(&cfg.minRouteSamples, "min-route-samples", 0, "require at least N normal-traffic requests matching each rule's route/method in shadow mode (0 = report only)")
	fs.BoolVar(&cfg.refine, "refine", false, "loop: automatically narrow rules rejected by the shadow gate using colliding corpus requests")
	fs.BoolVar(&cfg.exposeBlockHeader, "expose-block-header", false, "serve: keep X-Virtual-Patch rule-ID header visible in production -serve mode (hidden by default)")
	fs.StringVar(&cfg.decoyBundlePath, "decoy-bundle", "", "serve: optional Layer 1 offline inline-deception JSON bundle loaded into the gate")
	fs.DurationVar(&cfg.ruleTTL, "rule-ttl", 0, "optional TTL duration stamped onto approved rules' expires_at")
	fs.StringVar(&cfg.findings, "findings", "", "comma-separated ARTEX finding ids: proof traffic becomes the samples, baseline traffic the corpus")
	fs.StringVar(&cfg.dataDir, "data-dir", ".", "findings: the ARTEX data directory holding evidence/ (the server's -data-dir)")
	fs.StringVar(&cfg.retestPath, "retest-report", "", "findings + loop: write the per-finding retest as Markdown to this path")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	var (
		samples    []virtualpatch.Sample
		corpus     *virtualpatch.Corpus
		source     *findingpatch.Source
		findingIDs []int64
		err        error
	)
	if strings.TrimSpace(cfg.findings) != "" {
		findingIDs, err = parseFindingIDs(cfg.findings)
		if err != nil {
			return 2, err
		}
		var closeFindings func()
		samples, corpus, source, closeFindings, err = loadFromFindings(cfg, findingIDs, stdout)
		if err != nil {
			return 2, err
		}
		defer closeFindings()
		if cfg.corpusPath != "" {
			if corpus, err = virtualpatch.LoadCorpus(cfg.corpusPath); err != nil {
				return 2, err
			}
		}
	} else {
		if cfg.samplesPath == "" || cfg.corpusPath == "" {
			fs.Usage()
			return 2, fmt.Errorf("-samples and -corpus are required (or -findings)")
		}
		if samples, err = virtualpatch.LoadSamples(cfg.samplesPath); err != nil {
			return 2, err
		}
		if corpus, err = virtualpatch.LoadCorpus(cfg.corpusPath); err != nil {
			return 2, err
		}
	}
	if len(corpus.Requests) == 0 {
		return 2, fmt.Errorf("the normal-traffic corpus is empty: the shadow gate cannot prove anything (bind a baseline exchange to the finding, or pass -corpus)")
	}

	ledger, closeLedger, err := openLedger(cfg.ledgerPath)
	if err != nil {
		return 2, err
	}
	defer closeLedger()

	if cfg.loop {
		return runLoop(cfg, samples, corpus, ledger, stdout, source, findingIDs)
	}
	return runOnce(cfg, samples, corpus, ledger, stdout)
}

func parseFindingIDs(csv string) ([]int64, error) {
	var ids []int64
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("invalid finding id %q", part)
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("-findings names no finding")
	}
	return ids, nil
}

// loadFromFindings reads the loop inputs straight out of ARTEX: the finding
// rows, the traffic evidence bound to them and the preserved bodies. It is
// read-only — no finding, retest or status is written back.
func loadFromFindings(cfg config, ids []int64, stdout io.Writer) ([]virtualpatch.Sample, *virtualpatch.Corpus, *findingpatch.Source, func(), error) {
	dsn, dsnSource, err := artexconfig.PostgresDSN()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("database DSN unavailable: %w", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("open database (%s): %w", dsnSource, err)
	}
	cleanup := func() { _ = pg.Close() }
	// Evidence heads are encrypted at rest; without the same key the bound
	// traffic cannot be read and the run must fail rather than replay nothing.
	if err := pg.InitSecrets(artexconfig.KeyDir()); err != nil {
		cleanup()
		return nil, nil, nil, nil, fmt.Errorf("load the at-rest key: %w", err)
	}
	src := &findingpatch.Source{
		Findings: pg,
		Bodies:   evidence.New(pg, nil, filepath.Join(cfg.dataDir, "evidence")),
	}
	ctx := context.Background()
	samples, skipped, err := src.Samples(ctx, ids...)
	if err != nil {
		cleanup()
		return nil, nil, nil, nil, err
	}
	corpus, err := src.Corpus(ctx, ids...)
	if err != nil {
		cleanup()
		return nil, nil, nil, nil, err
	}
	fmt.Fprintf(stdout, "findings:           %v\n", ids)
	fmt.Fprintf(stdout, "samples from ARTEX: %d\n", len(samples))
	fmt.Fprintf(stdout, "baseline requests:  %d\n", len(corpus.Requests))
	for _, s := range skipped {
		fmt.Fprintf(stdout, "  skipped %s: %s\n", s.SampleID, s.Reason)
	}
	return samples, corpus, src, cleanup, nil
}

func openLedger(path string) (*virtualpatch.Ledger, func(), error) {
	if path == "" {
		return nil, func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return virtualpatch.NewLedger(f), func() { _ = f.Close() }, nil
}

func runOnce(cfg config, samples []virtualpatch.Sample, corpus *virtualpatch.Corpus, ledger *virtualpatch.Ledger, stdout io.Writer) (int, error) {
	ctx := context.Background()
	synth := &virtualpatch.HeuristicSynth{MinTokenLen: cfg.minToken}
	prop, err := synth.Synthesize(ctx, samples, cfg.round)
	if err != nil {
		return 2, err
	}
	verdicts, err := (&virtualpatch.Validator{MinRouteSamples: cfg.minRouteSamples}).Validate(ctx, prop.Rules, corpus)
	if err != nil {
		return 2, err
	}

	approved := make([]virtualpatch.Rule, 0, len(verdicts))
	rejected, falseBlocks := 0, 0
	for _, v := range verdicts {
		decision := virtualpatch.DecisionReject
		if v.Passed {
			decision = virtualpatch.DecisionApprove
			rule := v.Rule
			rule.Status = virtualpatch.StatusActive
			if cfg.ruleTTL > 0 {
				exp := time.Now().Add(cfg.ruleTTL)
				rule.ExpiresAt = &exp
			}
			approved = append(approved, rule)
		} else {
			rejected++
			falseBlocks += v.Result.Matched
		}
		if err := ledger.Record(virtualpatch.LedgerEntry{
			Round:    cfg.round,
			RuleID:   v.Rule.ID,
			Decision: decision,
			Reviewer: cfg.reviewer,
			Note:     v.Reason,
		}); err != nil {
			return 2, err
		}
	}

	fmt.Fprintf(stdout, "samples:            %d\n", len(samples))
	fmt.Fprintf(stdout, "normal requests:    %d (%s)\n", len(corpus.Requests), corpus.Source)
	fmt.Fprintf(stdout, "rules proposed:     %d\n", len(prop.Rules))
	fmt.Fprintf(stdout, "rules approved:     %d\n", len(approved))
	fmt.Fprintf(stdout, "rules rejected:     %d\n", rejected)
	fmt.Fprintf(stdout, "samples skipped:    %d\n", len(prop.Skipped))
	fmt.Fprintf(stdout, "false blocks:       %d\n", falseBlocks)
	for _, s := range prop.Skipped {
		fmt.Fprintf(stdout, "  skipped %s: %s\n", s.SampleID, s.Reason)
	}
	for _, v := range verdicts {
		state := "REJECT"
		if v.Passed {
			state = "APPROVE"
		}
		fmt.Fprintf(stdout, "  %s %s: %s\n", state, v.Rule.ID, v.Reason)
	}

	if err := writeOutputs(cfg, approved, stdout); err != nil {
		return 2, err
	}
	if cfg.strict && (rejected > 0 || len(approved) == 0) {
		return 1, nil
	}
	return 0, nil
}

func runLoop(cfg config, samples []virtualpatch.Sample, corpus *virtualpatch.Corpus, ledger *virtualpatch.Ledger, stdout io.Writer, source *findingpatch.Source, findingIDs []int64) (int, error) {
	if cfg.target == "" {
		return 2, fmt.Errorf("-loop needs -target (the protected application)")
	}
	gate, err := virtualpatch.NewGate(cfg.target)
	if err != nil {
		return 2, err
	}
	ln, err := net.Listen("tcp", cfg.gateAddr)
	if err != nil {
		return 2, err
	}
	srv := &http.Server{
		Handler:           gate,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	engine := &virtualpatch.Engine{
		Synth:            &virtualpatch.HeuristicSynth{MinTokenLen: cfg.minToken},
		Validator:        &virtualpatch.Validator{MinRouteSamples: cfg.minRouteSamples},
		Attacker:         &virtualpatch.ReplayAttacker{BaseURL: "http://" + ln.Addr().String(), Samples: samples},
		Activator:        virtualpatch.NewGateActivator(gate),
		Corpus:           corpus,
		MaxRounds:        cfg.maxRounds,
		EnableRefinement: cfg.refine,
		Ledger:           ledger,
		Reviewer:         cfg.reviewer,
	}
	rep, err := engine.Run(context.Background())
	if err != nil {
		return 2, err
	}

	fmt.Fprintf(stdout, "target:             %s\n", cfg.target)
	fmt.Fprintf(stdout, "gate:               http://%s\n", ln.Addr().String())
	fmt.Fprintf(stdout, "normal requests:    %d (%s)\n", rep.NormalRequests, corpus.Source)
	fmt.Fprintf(stdout, "rounds:             %d\n", len(rep.Rounds))
	for _, r := range rep.Rounds {
		fmt.Fprintf(stdout, "  round %d: bypasses %d, proposed %d, approved %d, rejected %d, activated %d\n",
			r.Round, r.Bypasses, r.Proposed, r.Approved, r.Rejected, r.Activated)
		for _, n := range r.Notes {
			fmt.Fprintf(stdout, "    %s\n", n)
		}
	}
	fmt.Fprintf(stdout, "converged:          %v (%s)\n", rep.Converged, rep.StoppedBecause)
	fmt.Fprintf(stdout, "final rules:        %d\n", len(rep.FinalRules))
	fmt.Fprintf(stdout, "false blocks:       %d (rate %.4f)\n", rep.FalseBlocks, rep.FalsePositiveRate)
	fmt.Fprintf(stdout, "gate blocked:       %d\n", gate.Blocked())

	if cfg.ruleTTL > 0 {
		exp := time.Now().Add(cfg.ruleTTL)
		for i := range rep.FinalRules {
			rep.FinalRules[i].ExpiresAt = &exp
		}
		gate.SetRules(rep.FinalRules)
	}
	if err := writeOutputs(cfg, rep.FinalRules, stdout); err != nil {
		return 2, err
	}
	code := 0
	if cfg.strict && !rep.Converged {
		code = 1
	}
	if source != nil && len(findingIDs) > 0 {
		retestCode, err := retestFindings(cfg, source, findingIDs, "http://"+ln.Addr().String(), stdout)
		if err != nil {
			return 2, err
		}
		if retestCode != 0 {
			code = retestCode
		}
	}
	if !cfg.serve {
		return code, nil
	}
	// Hide internal rule-ID headers in production -serve mode unless explicitly enabled.
	gate.SetExposeBlockHeader(cfg.exposeBlockHeader)
	if cfg.decoyBundlePath != "" {
		dec, err := virtualpatch.LoadDecoyBundle(cfg.decoyBundlePath)
		if err != nil {
			return 2, err
		}
		dec.OnHit(func(ev virtualpatch.DecoyEvent) {
			fmt.Fprintf(stdout, "decoy hit: %s %s from %s (ua=%q)\n", ev.Method, ev.Path, ev.RemoteIP, ev.UserAgent)
		})
		gate.SetDeception(dec)
	}
	fmt.Fprintf(stdout, "gate serving %d rule(s) on http://%s; press Ctrl-C to stop\n", len(gate.Rules()), ln.Addr().String())
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	return code, nil
}

// retestFindings replays each finding's own proof traffic through the gate that
// now carries the final rule set, and reports the verdict in the vocabulary
// ARTEX's retester agent uses. Nothing is written back to ARTEX: the report is
// evidence for a human, or for a retest session, to file.
func retestFindings(cfg config, source *findingpatch.Source, ids []int64, baseURL string, stdout io.Writer) (int, error) {
	results, err := (&findingpatch.Retester{Source: source, BaseURL: baseURL}).Retest(context.Background(), ids...)
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(stdout, "retest:\n")
	unfixed := 0
	for _, r := range results {
		fmt.Fprintf(stdout, "  finding #%d: %s — %s\n", r.FindingID, r.Verdict, r.Summary)
		if r.Verdict != findingpatch.VerdictFixed {
			unfixed++
		}
	}
	if cfg.retestPath != "" {
		if err := os.WriteFile(cfg.retestPath, []byte(findingpatch.Report(results)), 0o600); err != nil {
			return 0, err
		}
		fmt.Fprintf(stdout, "wrote %s\n", cfg.retestPath)
	}
	if cfg.strict && unfixed > 0 {
		return 1, nil
	}
	return 0, nil
}

func writeOutputs(cfg config, rules []virtualpatch.Rule, stdout io.Writer) error {
	if cfg.outPath != "" {
		blob, err := json.MarshalIndent(rules, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(cfg.outPath, append(blob, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "wrote %s\n", cfg.outPath)
	}
	if cfg.modsecPath != "" {
		fragment, err := virtualpatch.ModSecurityRules(rules, cfg.baseID)
		if err != nil {
			return err
		}
		if err := os.WriteFile(cfg.modsecPath, []byte(fragment), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "wrote %s\n", cfg.modsecPath)
	}
	return nil
}
