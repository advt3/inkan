package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/advt3/inkan/core/audit"
	"github.com/advt3/inkan/core/certs"
	"github.com/advt3/inkan/core/store"
	"github.com/alecthomas/kong"
)

type runtimeDeps struct {
	newStore func(lookup store.LookupEnv) store.Store
	lookup   store.LookupEnv
	stdout   io.Writer
	stderr   io.Writer
}

type cliRoot struct {
	Server struct {
		Issue serverIssueCmd `cmd:"" help:"Issue a server TLS certificate."`
	} `cmd:"" help:"Server certificate operations."`
	Client struct {
		Issue clientIssueCmd `cmd:"" help:"Issue a client certificate."`
	} `cmd:"" help:"Client certificate operations."`
	Fetch  fetchCmd  `cmd:"" help:"Fetch a leaf bundle from 1Password to a local directory."`
	Status statusCmd `cmd:"" help:"Inspect a leaf certificate."`
}

type serverIssueCmd struct {
	Issuer string   `required:"" name:"issuer" help:"Issuer CA reference (op://vault/item)."`
	CN     string   `required:"" name:"cn" help:"Certificate Common Name."`
	SAN    []string `required:"" name:"san" help:"Subject Alternative Name (DNS or IP)."`
	Out    string   `required:"" name:"out" help:"Output destination (op://vault/item or directory)."`
	Days   int      `default:"825" name:"days" help:"Validity period in days."`
	Force  bool     `name:"force" help:"Overwrite existing output."`
}

type clientIssueCmd struct {
	Issuer   string `required:"" name:"issuer" help:"Issuer CA reference (op://vault/item)."`
	CN       string `required:"" name:"cn" help:"Device Common Name."`
	Out      string `required:"" name:"out" help:"Output destination (op://vault/item or directory)."`
	Days     int    `default:"1825" name:"days" help:"Validity period in days."`
	Force    bool   `name:"force" help:"Overwrite existing output."`
	AuditCSV string `name:"audit-csv" help:"Optional CSV file for issued certificate audit log."`
}

// Validate rejects non-positive --days before any store access.
func (c *serverIssueCmd) Validate() error { return validateDays(c.Days) }

// Validate rejects non-positive --days before any store access.
func (c *clientIssueCmd) Validate() error { return validateDays(c.Days) }

func validateDays(days int) error {
	if days <= 0 {
		return fmt.Errorf("--days must be positive, got %d", days)
	}
	return nil
}

type fetchCmd struct {
	Ref   string `required:"" name:"ref" help:"Leaf reference (op://vault/item)."`
	Out   string `required:"" name:"out" help:"Local output directory."`
	Force bool   `name:"force" help:"Overwrite existing files."`
}

type statusCmd struct {
	Ref string `required:"" name:"ref" help:"Leaf reference (op://vault/item or local .crt path)."`
}

func defaultDeps() runtimeDeps {
	return runtimeDeps{
		newStore: func(lookup store.LookupEnv) store.Store {
			return store.NewRouter(lookup)
		},
		lookup: os.LookupEnv,
		stdout: os.Stdout,
		stderr: os.Stderr,
	}
}

func run(args []string, deps runtimeDeps) int {
	var cli cliRoot
	parser, err := kong.New(
		&cli,
		kong.Name("certctl"),
		kong.Writers(deps.stdout, deps.stderr),
		kong.Exit(func(int) {}),
	)
	if err != nil {
		fmt.Fprintln(deps.stderr, err)
		return 1
	}

	kctx, err := parser.Parse(args)
	if err != nil {
		fmt.Fprintln(deps.stderr, err)
		return 2
	}

	ctx := context.Background()
	st := deps.newStore(deps.lookup)

	switch kctx.Command() {
	case "server issue":
		svc := certs.NewService(st, nil, nil)
		res, err := svc.IssueServer(ctx, certs.IssueServerRequest{
			IssuerRef: cli.Server.Issue.Issuer,
			CN:        cli.Server.Issue.CN,
			SANs:      cli.Server.Issue.SAN,
			OutRef:    cli.Server.Issue.Out,
			Days:      cli.Server.Issue.Days,
			Force:     cli.Server.Issue.Force,
		})
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "serial=%s not_after=%s\n", res.Serial, res.NotAfter.Format(time.RFC3339))
	case "client issue":
		var sink audit.Sink
		if cli.Client.Issue.AuditCSV != "" {
			sink = &audit.CSVSink{Path: cli.Client.Issue.AuditCSV}
		}
		svc := certs.NewService(st, sink, nil)
		res, err := svc.IssueClient(ctx, certs.IssueClientRequest{
			IssuerRef: cli.Client.Issue.Issuer,
			CN:        cli.Client.Issue.CN,
			OutRef:    cli.Client.Issue.Out,
			Days:      cli.Client.Issue.Days,
			Force:     cli.Client.Issue.Force,
		})
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "serial=%s not_after=%s\n", res.Serial, res.NotAfter.Format(time.RFC3339))
	case "fetch":
		svc := certs.NewService(st, nil, nil)
		if err := svc.Fetch(ctx, certs.FetchRequest{
			Ref:    cli.Fetch.Ref,
			OutDir: cli.Fetch.Out,
			Force:  cli.Fetch.Force,
		}); err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
	case "status":
		svc := certs.NewService(st, nil, nil)
		res, err := svc.Status(ctx, cli.Status.Ref)
		if res != nil {
			fmt.Fprintf(deps.stdout, "subject=%s sans=%s serial=%s not_after=%s days_left=%d\n",
				res.Subject, strings.Join(res.SANs, ","), res.Serial,
				res.NotAfter.Format(time.RFC3339), res.DaysLeft)
		}
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
	default:
		fmt.Fprintf(deps.stderr, "unknown command %q\n", kctx.Command())
		return 2
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], defaultDeps()))
}
