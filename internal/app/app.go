// Package app implements the gs-secrets command-line interface.
//
// Run is the single entry point: it parses flags, dispatches to the store,
// and returns an error for every failure path. The main package only
// forwards the process arguments and maps errors to the exit code.
package app

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/guionardo/gs-secrets/pkg/secrets"
)

// version is the release version, injected at build time with
//
//	-ldflags "-X github.com/guionardo/gs-secrets/internal/app.version=v1.2.3"
//
// It defaults to "dev" for locally built binaries.
var version = "dev"

// ErrNoCommand is returned when no command flag was given.
var ErrNoCommand = errors.New("no command specified: use --set, --get, --delete, --list, --rekey, --export-key or --import-key")

// ErrMultipleCommands is returned when more than one command flag was given.
var ErrMultipleCommands = errors.New("specify exactly one command: --set, --get, --delete, --list, --rekey, --export-key or --import-key")

// newOSKeyProvider creates the OS credential-store provider for the CLI. A
// zero timeout means the provider default. It is a package variable so tests
// can substitute an in-memory provider.
var newOSKeyProvider = func(service, account string, timeout time.Duration) (secrets.KeyProvider, error) {
	if timeout > 0 {
		return secrets.NewOSKeyProvider(service, account, secrets.WithOSKeyTimeout(timeout))
	}
	return secrets.NewOSKeyProvider(service, account)
}

// options holds the parsed flags of a single invocation.
type options struct {
	command        string // set | get | delete | list | rekey
	key            string
	value          string
	valueFromStdin bool
	prompt         bool
	ttl            time.Duration
	storeFile      string
	keyFile        string
	keyProvider    string
	keyService     string
	keyAccount     string
	keyTimeout     time.Duration
	exportKeyFile  string
	importKeyFile  string
	outputFile     string
	verbose        bool
	version        bool
	rekey          bool
}

// Run executes the gs-secrets CLI with the given arguments. stdin provides
// secret values for `--set key` (or the masked prompt); stdout receives
// command output (secret values, key lists, version) and nothing else;
// stderr receives diagnostics and verbose messages. Secret values never
// appear on stderr or in returned errors.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if opts.version {
		fmt.Fprintf(stdout, "gs-secrets %s\n", version)
		return nil
	}
	if opts.storeFile == "" {
		opts.storeFile, err = secrets.DefaultStoreFile()
		if err != nil {
			return fmt.Errorf("resolve default vault path: %w", err)
		}
	}
	if opts.command == "export-key" || opts.command == "import-key" {
		return executeKeyTransfer(opts, stderr)
	}

	out := io.Writer(stdout)
	if opts.outputFile != "" {
		f, err := os.Create(opts.outputFile) // #nosec G304 -- user-provided --output path
		if err != nil {
			return fmt.Errorf("create output file: %w", err)
		}
		defer func() { _ = f.Close() }()
		out = f
	}

	storeOpts, err := buildStoreOptions(opts)
	if err != nil {
		return err
	}
	s, err := secrets.New(opts.storeFile, storeOpts...)
	if err != nil {
		return err
	}
	return execute(opts, s, stdin, out, stderr)
}

// buildStoreOptions selects the master key backend from the CLI flags. The
// default remains the file provider; --key-provider os uses the OS credential
// store and never falls back to a file.
func buildStoreOptions(opts *options) ([]secrets.Option, error) {
	switch opts.keyProvider {
	case "", "file":
		if opts.keyFile == "" {
			return nil, nil
		}
		return []secrets.Option{secrets.WithKeyFile(opts.keyFile)}, nil
	case "os":
		provider, err := buildKeyProvider(opts)
		if err != nil {
			return nil, err
		}
		return []secrets.Option{secrets.WithKeyProvider(provider)}, nil
	default:
		return nil, fmt.Errorf("unknown key provider %q: use file or os", opts.keyProvider)
	}
}

// buildKeyProvider constructs the selected provider without opening a vault,
// for key export/import commands that must work before a key exists.
func buildKeyProvider(opts *options) (secrets.KeyProvider, error) {
	switch opts.keyProvider {
	case "", "file":
		keyFile := opts.keyFile
		if keyFile == "" {
			keyFile = filepath.Join(filepath.Dir(opts.storeFile), ".gs-secrets.key")
		}
		return secrets.NewFileKeyProvider(keyFile), nil
	case "os":
		return newOSKeyProvider(opts.keyService, opts.keyAccount, opts.keyTimeout)
	default:
		return nil, fmt.Errorf("unknown key provider %q: use file or os", opts.keyProvider)
	}
}

// executeKeyTransfer handles --export-key and --import-key. These commands
// operate on the provider directly so recovery works when the vault exists
// but its key is missing.
func executeKeyTransfer(opts *options, stderr io.Writer) error {
	provider, err := buildKeyProvider(opts)
	if err != nil {
		return err
	}
	switch opts.command {
	case "export-key":
		if err := secrets.ExportKey(provider, opts.storeFile, opts.exportKeyFile); err != nil {
			return err
		}
		if opts.verbose {
			fmt.Fprintf(stderr, "master key exported: %s\n", opts.exportKeyFile)
		}
	case "import-key":
		if err := secrets.ImportKey(provider, opts.storeFile, opts.importKeyFile); err != nil {
			return err
		}
		if opts.verbose {
			fmt.Fprintf(stderr, "master key imported\n")
		}
	}
	return nil
}

// execute runs the selected command against the store.
func execute(opts *options, s *secrets.Store, stdin io.Reader, out, stderr io.Writer) error {
	switch opts.command {
	case "set":
		return executeSet(opts, s, stdin, stderr)
	case "get":
		value, ok := s.Get(opts.key)
		if !ok {
			return fmt.Errorf("secret not found for key: %s", opts.key)
		}
		fmt.Fprintln(out, value)
		if opts.verbose {
			fmt.Fprintf(stderr, "secret retrieved: %s\n", opts.key)
		}
	case "delete":
		if err := s.Delete(opts.key); err != nil {
			return err
		}
		if opts.verbose {
			fmt.Fprintf(stderr, "secret deleted: %s\n", opts.key)
		}
	case "list":
		for _, k := range s.List() {
			fmt.Fprintln(out, k)
		}
	case "rekey":
		if err := s.Rekey(); err != nil {
			return err
		}
		if opts.verbose {
			fmt.Fprintf(stderr, "master key rotated\n")
		}
	}
	return nil
}

// parseFlags defines the flag set, parses args, and validates command
// selection. Flag errors are printed to stderr by the flag package itself.
func parseFlags(args []string, stderr io.Writer) (*options, error) {
	opts := &options{}
	var setArg, getArg, deleteArg string
	var list bool

	fs := flag.NewFlagSet("gs-secrets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `gs-secrets - poor-man's secret vault

Usage:
  gs-secrets --set key=value [--ttl DURATION] [--store PATH] [--keyfile PATH]
  gs-secrets --get key [--output FILE] [--store PATH] [--keyfile PATH]
  gs-secrets --delete key [--store PATH] [--keyfile PATH]
  gs-secrets --list [--store PATH] [--keyfile PATH]
  gs-secrets --rekey [--store PATH] [--keyfile PATH]
  gs-secrets --export-key FILE [--store PATH] [provider flags]
  gs-secrets --import-key FILE [--store PATH] [provider flags]
  gs-secrets --version

  Use --key-provider os --key-account ACCOUNT [--key-service SERVICE]
  [--key-timeout DURATION] to keep the master key in the OS credential
  store instead of a key file. The OS keychain timeout defaults to 20s.
  Use a unique account per vault; account names ending in .bak and ':'
  in either identifier are rejected.
  --export-key writes a raw 32-byte key file (refusing overwrite);
  --import-key imports one into the selected provider (refusing overwrite).

Flags:
`)
		fs.PrintDefaults()
	}
	fs.StringVar(&setArg, "set", "", "store a secret, in key=value form")
	fs.StringVar(&getArg, "get", "", "retrieve the secret for a key")
	fs.StringVar(&deleteArg, "delete", "", "delete the secret for a key")
	fs.BoolVar(&list, "list", false, "list stored keys")
	fs.BoolVar(&opts.rekey, "rekey", false, "rotate the master key and re-encrypt the vault")
	fs.StringVar(&opts.exportKeyFile, "export-key", "", "export the master key to FILE as a raw 32-byte key file (refuses overwrite)")
	fs.StringVar(&opts.importKeyFile, "import-key", "", "import a raw 32-byte master key from FILE into the selected provider (refuses overwrite)")
	fs.BoolVar(&opts.prompt, "prompt", false, "read the secret value for --set from a masked terminal prompt instead of stdin")
	fs.BoolVar(&opts.version, "version", false, "print version and exit")
	fs.DurationVar(&opts.ttl, "ttl", 0, "time to live for a secret set with --set (e.g. 1h, 30m); 0 means never expire")
	fs.StringVar(&opts.storeFile, "store", "", "path to the secrets vault (default: <user config dir>/gs-secrets/.store)")
	fs.StringVar(&opts.keyFile, "keyfile", "", "path to the master key file (default: <vault dir>/.gs-secrets.key)")
	fs.StringVar(&opts.keyProvider, "key-provider", "file", "master key backend: file or os (OS credential store)")
	fs.StringVar(&opts.keyService, "key-service", "gs-secrets", "OS credential store service name (with --key-provider os; must not contain ':')")
	fs.StringVar(&opts.keyAccount, "key-account", "", "OS credential store account name (required with --key-provider os; unique per vault, no ':' or .bak suffix)")
	fs.DurationVar(&opts.keyTimeout, "key-timeout", 0, "OS credential store operation timeout (with --key-provider os; default 20s)")
	fs.StringVar(&opts.outputFile, "output", "", "write command output to FILE instead of stdout")
	fs.BoolVar(&opts.verbose, "verbose", false, "print progress messages to stderr")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if opts.version {
		return opts, nil
	}
	if err := validateKeyProviderFlags(opts, fs); err != nil {
		return nil, err
	}

	var err error
	opts.key, opts.value, opts.valueFromStdin, err = parseSet(setArg)
	if err != nil {
		return nil, err
	}
	if opts.prompt && !opts.valueFromStdin {
		return nil, errors.New("--prompt can only be used with --set key (no inline value)")
	}
	if err := validateCommands(setArg != "", getArg != "", deleteArg != "", list, opts.rekey, opts.exportKeyFile != "", opts.importKeyFile != ""); err != nil {
		if errors.Is(err, ErrNoCommand) {
			fs.Usage()
		}
		return nil, err
	}
	selectCommand(opts, setArg, getArg, deleteArg, list)
	return opts, nil
}

// selectCommand maps the single validated command flag to opts.command/opts.key.
func selectCommand(opts *options, setArg, getArg, deleteArg string, list bool) {
	switch {
	case setArg != "":
		opts.command = "set"
	case getArg != "":
		opts.command = "get"
		opts.key = getArg
	case deleteArg != "":
		opts.command = "delete"
		opts.key = deleteArg
	case list:
		opts.command = "list"
	case opts.rekey:
		opts.command = "rekey"
	case opts.exportKeyFile != "":
		opts.command = "export-key"
	case opts.importKeyFile != "":
		opts.command = "import-key"
	}
}

// validateKeyProviderFlags rejects contradictory master key provider flags so
// a typo cannot silently fall back to the default file provider.
func validateKeyProviderFlags(opts *options, fs *flag.FlagSet) error {
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	switch opts.keyProvider {
	case "file":
		if set["key-account"] || set["key-service"] || set["key-timeout"] {
			return errors.New("--key-account, --key-service and --key-timeout require --key-provider os")
		}
		return nil
	case "os":
		if opts.keyFile != "" {
			return errors.New("--keyfile cannot be used with --key-provider os")
		}
		if opts.keyAccount == "" {
			return errors.New("--key-provider os requires --key-account")
		}
		if set["key-timeout"] && opts.keyTimeout <= 0 {
			return errors.New("--key-timeout must be positive")
		}
		return nil
	default:
		return fmt.Errorf("unknown --key-provider %q: use file or os", opts.keyProvider)
	}
}

// parseSet splits a --set argument into key and value. An empty --set
// argument is not an error; the caller validates command selection.
//
// Two forms are supported:
//
//	--set key=value   inline value (convenient for non-sensitive data)
//	--set key         value read from stdin (or a --prompt); keeps the
//	                  secret out of the process argument list
//
// Error messages never include the argument, because it may contain a
// secret value.
func parseSet(setArg string) (key, value string, fromStdin bool, err error) {
	if setArg == "" {
		return "", "", false, nil
	}
	k, v, hasValue := strings.Cut(setArg, "=")
	key = strings.TrimSpace(k)
	if key == "" {
		return "", "", false, errors.New("invalid --set: key cannot be empty")
	}
	if !hasValue {
		return key, "", true, nil
	}
	return key, strings.TrimSpace(v), false, nil
}

// executeSet stores a secret, resolving the value from the inline flag,
// stdin, or the masked prompt as selected during parsing.
func executeSet(opts *options, s *secrets.Store, stdin io.Reader, stderr io.Writer) error {
	value := opts.value
	if opts.valueFromStdin {
		v, err := readSecret(stdin, opts.prompt, stderr)
		if err != nil {
			return err
		}
		value = v
	}
	if err := s.Set(opts.key, value, opts.ttl); err != nil {
		return err
	}
	if opts.verbose {
		fmt.Fprintf(stderr, "secret set: %s\n", opts.key)
	}
	return nil
}

// readSecret obtains the value for --set key: either from the masked
// terminal prompt (--prompt) or by consuming stdin to EOF. With --prompt the
// input must be a terminal; otherwise the caller would not see the echo
// suppression and might assume the input was read.
func readSecret(stdin io.Reader, prompt bool, stderr io.Writer) (string, error) {
	if prompt {
		f, ok := stdin.(*os.File)
		if !ok || !term.IsTerminal(int(f.Fd())) {
			return "", errors.New("--prompt requires an interactive terminal")
		}
		b, err := term.ReadPassword(int(f.Fd()))
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		fmt.Fprintln(stderr)
		return string(b), nil
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	value := string(data)
	value = strings.TrimSuffix(value, "\n")
	value = strings.TrimSuffix(value, "\r")
	return value, nil
}

// validateCommands enforces that exactly one command flag was provided.
func validateCommands(hasSet, hasGet, hasDelete, hasList, hasRekey, hasExport, hasImport bool) error {
	count := 0
	for _, present := range []bool{hasSet, hasGet, hasDelete, hasList, hasRekey, hasExport, hasImport} {
		if present {
			count++
		}
	}
	switch count {
	case 0:
		return ErrNoCommand
	case 1:
		return nil
	default:
		return ErrMultipleCommands
	}
}
