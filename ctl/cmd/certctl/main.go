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
	"github.com/advt3/inkan/core/pki"
	"github.com/advt3/inkan/core/secrets"
	"github.com/advt3/inkan/core/store"
	"github.com/alecthomas/kong"
)

type runtimeDeps struct {
	newStore func(lookup store.LookupEnv) store.Store
	lookup   store.LookupEnv
	runner   certs.CommandRunner
	stdout   io.Writer
	stderr   io.Writer
}

type cliRoot struct {
	CA struct {
		Init               caInitCmd               `cmd:"" name:"init" help:"Create a self-signed Root CA in 1Password."`
		IssueIntermediate  caIssueIntermediateCmd  `cmd:"" name:"issue-intermediate" help:"Issue an intermediate CA signed by a Root CA."`
		RotateIntermediate caRotateIntermediateCmd `cmd:"" name:"rotate-intermediate" help:"Rotate an intermediate CA by issuing a replacement."`
		Install            caInstallCmd            `cmd:"" name:"install" help:"Install a Root CA certificate into the OS trust store."`
	} `cmd:"" help:"Certificate authority operations."`
	Server struct {
		Issue serverIssueCmd `cmd:"" help:"Issue a server TLS certificate."`
	} `cmd:"" help:"Server certificate operations."`
	Client struct {
		Issue clientIssueCmd `cmd:"" help:"Issue a client certificate."`
	} `cmd:"" help:"Client certificate operations."`
	Codesign struct {
		Issue codesignIssueCmd `cmd:"" help:"Issue a code-signing certificate."`
	} `cmd:"" help:"Code-signing certificate operations."`
	Secret struct {
		Generate secretGenerateCmd `cmd:"" name:"generate" help:"Generate random secret fields into a new 1Password item."`
	} `cmd:"" help:"Secret item operations."`
	Fetch  fetchCmd  `cmd:"" help:"Fetch a leaf bundle from 1Password to a local directory."`
	Status statusCmd `cmd:"" help:"Inspect a leaf certificate."`
}

type caInitCmd struct {
	CN   string `required:"" name:"cn" help:"Root CA Common Name."`
	Out  string `required:"" name:"out" help:"Output destination (op://vault/item)."`
	Days int    `default:"7300" name:"days" help:"Validity period in days."`
}

type caIssueIntermediateCmd struct {
	Issuer string   `required:"" name:"issuer" help:"Root CA reference (op://vault/item)."`
	CN     string   `required:"" name:"cn" help:"Intermediate CA Common Name."`
	EKU    []string `required:"" name:"eku" help:"Extended Key Usage (serverAuth, clientAuth, codeSigning)."`
	Out    string   `required:"" name:"out" help:"Output destination (op://vault/item)."`
	Days   int      `default:"1825" name:"days" help:"Validity period in days."`
}

type caRotateIntermediateCmd struct {
	Issuer string `required:"" name:"issuer" help:"Root CA reference (op://vault/item)."`
	From   string `required:"" name:"from" help:"Existing intermediate CA reference (op://vault/item)."`
	Out    string `required:"" name:"out" help:"Output destination (op://vault/item)."`
	Days   int    `default:"1825" name:"days" help:"Validity period in days."`
}

type caInstallCmd struct {
	Ref      string `required:"" name:"ref" help:"CA reference (op://vault/item or local .crt path)."`
	TrustDir string `name:"trust-dir" help:"Override Linux CA trust directory."`
}

// Validate rejects non-positive --days before any store access.
func (c *caInitCmd) Validate() error { return validateDays(c.Days) }

// Validate rejects non-positive --days and unknown --eku before any store access.
func (c *caIssueIntermediateCmd) Validate() error {
	if err := validateDays(c.Days); err != nil {
		return err
	}
	_, err := pki.ParseEKUs(c.EKU)
	return err
}

// Validate rejects non-positive --days before any store access.
func (c *caRotateIntermediateCmd) Validate() error { return validateDays(c.Days) }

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

type codesignIssueCmd struct {
	Issuer string `required:"" name:"issuer" help:"Issuer CA reference (op://vault/item)."`
	CN     string `required:"" name:"cn" help:"Certificate Common Name."`
	Out    string `required:"" name:"out" help:"Output destination (op://vault/item)."`
	Days   int    `default:"825" name:"days" help:"Validity period in days."`
}

// Validate rejects non-positive --days and non-op:// --out before any store access.
func (c *codesignIssueCmd) Validate() error {
	if strings.TrimSpace(c.CN) == "" {
		return fmt.Errorf("--cn must not be empty")
	}
	if err := validateDays(c.Days); err != nil {
		return err
	}
	if !store.IsOpRef(c.Out) {
		return fmt.Errorf("--out %q must use op:// scheme", c.Out)
	}
	return nil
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

type secretGenerateCmd struct {
	Out       string   `required:"" name:"out" help:"Output destination (op://vault/item)."`
	Category  string   `default:"secure-note" name:"category" help:"1Password item category (login or secure-note)."`
	Set       []string `name:"set" sep:"none" help:"Fixed non-secret text field (name=value); appears in process argv."`
	Field     []string `required:"" name:"field" sep:"none" help:"Generated secret field (name=hex:N, 16-128 bytes)."`
	IfMissing bool     `name:"if-missing" help:"Succeed without modifying if the item already exists."`
}

func (c *secretGenerateCmd) toRequest() (secrets.Request, error) {
	literals := make([]secrets.LiteralSpec, 0, len(c.Set))
	for _, raw := range c.Set {
		lit, err := secrets.ParseLiteralSpec(raw)
		if err != nil {
			return secrets.Request{}, err
		}
		literals = append(literals, lit)
	}
	fields := make([]secrets.FieldSpec, 0, len(c.Field))
	for _, raw := range c.Field {
		f, err := secrets.ParseFieldSpec(raw)
		if err != nil {
			return secrets.Request{}, err
		}
		fields = append(fields, f)
	}
	return secrets.Request{
		OutRef:    c.Out,
		Category:  c.Category,
		Literals:  literals,
		Fields:    fields,
		IfMissing: c.IfMissing,
	}, nil
}

// Validate parses flags and validates the secret generation request before any store access.
func (c *secretGenerateCmd) Validate() error {
	req, err := c.toRequest()
	if err != nil {
		return err
	}
	return secrets.Validate(req)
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
	case "ca init":
		svc := certs.NewService(st, nil, nil)
		res, err := svc.InitRootCA(ctx, certs.InitRootCARequest{
			CN:     cli.CA.Init.CN,
			OutRef: cli.CA.Init.Out,
			Days:   cli.CA.Init.Days,
		})
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "serial=%s ref=%s not_after=%s\n", res.Serial, res.Ref, res.NotAfter.Format(time.RFC3339))
	case "ca issue-intermediate":
		svc := certs.NewService(st, nil, nil)
		res, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
			IssuerRef: cli.CA.IssueIntermediate.Issuer,
			CN:        cli.CA.IssueIntermediate.CN,
			EKUs:      cli.CA.IssueIntermediate.EKU,
			OutRef:    cli.CA.IssueIntermediate.Out,
			Days:      cli.CA.IssueIntermediate.Days,
		})
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "serial=%s ref=%s not_after=%s\n", res.Serial, res.Ref, res.NotAfter.Format(time.RFC3339))
	case "ca rotate-intermediate":
		svc := certs.NewService(st, nil, nil)
		res, err := svc.RotateIntermediateCA(ctx, certs.RotateIntermediateCARequest{
			IssuerRef: cli.CA.RotateIntermediate.Issuer,
			FromRef:   cli.CA.RotateIntermediate.From,
			OutRef:    cli.CA.RotateIntermediate.Out,
			Days:      cli.CA.RotateIntermediate.Days,
		})
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "serial=%s ref=%s not_after=%s\n", res.Serial, res.Ref, res.NotAfter.Format(time.RFC3339))
	case "ca install":
		svc := certs.NewService(st, nil, nil)
		if err := svc.InstallCA(ctx, cli.CA.Install.Ref, deps.runner, cli.CA.Install.TrustDir); err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
		fmt.Fprintf(deps.stdout, "installed ref=%s\n", cli.CA.Install.Ref)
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
	case "codesign issue":
		svc := certs.NewService(st, nil, nil)
		res, err := svc.IssueCodeSigning(ctx, certs.IssueCodeSigningRequest{
			IssuerRef: cli.Codesign.Issue.Issuer,
			CN:        cli.Codesign.Issue.CN,
			OutRef:    cli.Codesign.Issue.Out,
			Days:      cli.Codesign.Issue.Days,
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
	case "secret generate":
		req, err := cli.Secret.Generate.toRequest()
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 2
		}
		res, err := secrets.Generate(ctx, st, req)
		if err != nil {
			fmt.Fprintln(deps.stderr, err)
			return 1
		}
		if !res.Created {
			fmt.Fprintf(deps.stdout, "ref=%s status=exists\n", res.Ref)
		} else {
			fmt.Fprintf(deps.stdout, "ref=%s fields=%s\n", res.Ref, strings.Join(res.Names, ","))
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
