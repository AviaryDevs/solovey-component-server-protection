package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	featureModule = "github.com/AviaryDevs/solovey-component-server-protection"
	hostModule    = "github.com/AviaryDevs/solovey-host"
	nftAdapter    = "github.com/AviaryDevs/solovey-platform/network/nftadapter"
	planner       = "github.com/AviaryDevs/solovey-runtime/network/planner"
	helperBinding = featureModule + "/binding/helper"
	helperEngine  = "binding/helper/engine.go"
	helperRequest = "binding/helper/protocol.go"
	nginxBackend  = "binding/helper/nginx_backend.go"
	nginxIdentity = "binding/helper/nginx_identity_unix.go"
)

// The application still admits the managed root and DB generation. Policy
// and workflows do not import the broker-side execution binding.
func approvedOwnerImport(relative, imported string) bool {
	if imported == helperBinding {
		return false
	}
	if !strings.Contains(imported, ".") || imported == featureModule || strings.HasPrefix(imported, featureModule+"/") || imported == hostModule || strings.HasPrefix(imported, hostModule+"/") || imported == "golang.org/x/sys/windows" {
		return true
	}
	switch imported {
	case "gorm.io/gorm", "gorm.io/gorm/clause":
		return strings.HasPrefix(relative, "service/repository/")
	case "github.com/mattn/go-sqlite3":
		return relative == "service/backendstore/admission.go" || relative == "service/repository/durable_transition.go"
	case nftAdapter:
		return relative == "service/artifacts/operations.go" || relative == helperEngine || relative == helperRequest
	case planner:
		return relative == "service/artifacts/recovery.go"
	case "github.com/AviaryDevs/solovey-platform/executableobject", "github.com/AviaryDevs/solovey-platform/processevidence":
		return relative == nginxBackend
	case "github.com/AviaryDevs/solovey-platform/listenerevidence":
		return relative == "binding/helper/nginx_listener_linux.go"
	}
	return false
}

// These are the filesystem operations used by the storage and durability
// boundary. Decision and workflow packages still have no filesystem access.
var artifactOSSelectors = map[string]string{
	"service/artifacts/operation_state.go":          "ReadFile",
	"service/artifacts/operations.go":               "ErrNotExist ReadFile",
	"service/artifacts/orphans.go":                  "ModeSymlink ReadDir ReadFile",
	"service/artifacts/root_identity_linux.go":      "FileMode Getegid Geteuid Lstat ModeSymlink",
	"service/artifacts/root_identity_other.go":      "FileMode",
	"service/artifacts/storage.go":                  "Chmod CreateTemp ErrNotExist Lstat MkdirAll ModeSymlink Open ReadFile Remove RemoveAll Rename Stat",
	"service/artifacts/storage_durability_linux.go": "Open",
	helperEngine:  "Open",
	nginxBackend:  "Chmod CreateTemp ErrNotExist File Lstat MkdirAll ModeSymlink Open ReadFile Readlink Remove RemoveAll Rename Stat Symlink",
	nginxIdentity: "FileInfo",
	"binding/helper/nginx_identity_windows.go": "FileInfo",
}

func allowedArtifactOSSelector(relative, member string) bool {
	return strings.Contains(" "+artifactOSSelectors[relative]+" ", " "+member+" ")
}

func TestFeatureHasNoPrivateProductOrExecutionOwner(t *testing.T) {
	root := ".."
	if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && (entry.Name() == "node_modules" || strings.HasPrefix(entry.Name(), ".") && name != root) {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			return err
		}
		aliases := map[string]string{}
		for _, item := range file.Imports {
			imported, err := strconv.Unquote(item.Path.Value)
			if err != nil {
				return err
			}
			if !approvedOwnerImport(relative, imported) {
				t.Errorf("%s imports unapproved module %s", relative, imported)
			}
			if imported == "os/exec" && relative != nginxBackend || imported == "unsafe" || strings.HasPrefix(imported, "database/") || strings.HasPrefix(imported, "net/http") {
				t.Errorf("%s imports execution/storage owner %s", relative, imported)
			}
			if imported == "io/fs" && relative != "service/fronting/reconcile_v2.go" && relative != "service/artifacts/orphans.go" {
				t.Errorf("%s imports filesystem authority", relative)
			}
			if imported == "os" && relative != "service/operations/manager.go" && relative != "service/operations/pid_unix.go" && artifactOSSelectors[relative] == "" {
				t.Errorf("%s imports filesystem authority", relative)
			}
			if imported == "syscall" && relative != "service/operations/pid_unix.go" && relative != "service/artifacts/root_identity_linux.go" && relative != nginxIdentity {
				t.Errorf("%s imports syscall authority", relative)
			}
			if imported == "golang.org/x/sys/windows" && relative != "service/operations/pid_windows.go" {
				t.Errorf("%s imports platform authority", relative)
			}
			if (imported == nftAdapter || imported == planner) && (item.Name == nil || item.Name.Name == "." || item.Name.Name == "_") {
				t.Errorf("%s must give %s an explicit package alias", relative, imported)
			}
			if (imported == "os" || imported == "os/exec" || imported == "syscall" || imported == "io/fs" || imported == "net" || imported == "golang.org/x/sys/windows") && item.Name != nil && item.Name.Name == "." {
				t.Errorf("%s cannot dot import %s", relative, imported)
			}
			alias := filepath.Base(imported)
			if item.Name != nil {
				alias = item.Name.Name
			}
			aliases[alias] = imported
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Signal" {
					identifier, imported := selector.X.(*ast.Ident)
					if imported && aliases[identifier.Name] == "syscall" {
						zero := len(call.Args) == 1
						if zero {
							literal, ok := call.Args[0].(*ast.BasicLit)
							zero = ok && literal.Kind == token.INT && literal.Value == "0"
						}
						if relative != "service/operations/pid_unix.go" || !zero {
							t.Errorf("%s attempts a mutating process signal", relative)
						}
					} else if relative != "service/operations/pid_unix.go" {
						t.Errorf("%s attempts process signaling", relative)
					}
				}
			}
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			identifier, ok := selector.X.(*ast.Ident)
			if !ok {
				return true
			}
			imported := aliases[identifier.Name]
			allowed := true
			switch imported {
			case "io/fs":
				allowed = selector.Sel.Name == "ErrNotExist" || selector.Sel.Name == "DirEntry" && relative == "service/artifacts/orphans.go"
			case "os":
				allowed = selector.Sel.Name == "Getpid" && relative == "service/operations/manager.go" || (selector.Sel.Name == "FindProcess" || selector.Sel.Name == "ErrProcessDone") && relative == "service/operations/pid_unix.go" || allowedArtifactOSSelector(relative, selector.Sel.Name)
			case "os/exec":
				allowed = relative == nginxBackend && selector.Sel.Name == "CommandContext"
			case "syscall":
				allowed = relative == "service/operations/pid_unix.go" && (selector.Sel.Name == "Signal" || selector.Sel.Name == "EPERM" || selector.Sel.Name == "ESRCH") || (relative == "service/artifacts/root_identity_linux.go" || relative == nginxIdentity) && selector.Sel.Name == "Stat_t"
			case nftAdapter:
				switch relative {
				case helperEngine:
					allowed = strings.Contains("|Engine|NewEngine|NewEngineWithExecutor|", "|"+selector.Sel.Name+"|")
				case helperRequest:
					allowed = strings.Contains("|ManagedRoot|NFTExecutor|ValidateApplyRequest|ValidateRequest|ValidateRollbackRequest|", "|"+selector.Sel.Name+"|")
				default:
					allowed = selector.Sel.Name == "DeleteOwnedTableCandidate"
				}
			case planner:
				allowed = selector.Sel.Name == "ProtectionFamily" || selector.Sel.Name == "ProtectionTable"
			case "golang.org/x/sys/windows":
				allowed = strings.Contains("|OpenProcess|PROCESS_QUERY_LIMITED_INFORMATION|ERROR_INVALID_PARAMETER|CloseHandle|GetExitCodeProcess|", "|"+selector.Sel.Name+"|")
			case "net":
				allowed = !strings.HasPrefix(selector.Sel.Name, "Listen") && !strings.HasPrefix(selector.Sel.Name, "Dial") || selector.Sel.Name == "Dialer" && relative == "service/udpguard/plain_udp_probe.go"
			}
			if !allowed {
				t.Errorf("%s uses unowned operation %s.%s", relative, imported, selector.Sel.Name)
			}
			return true
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecutionBindingIsNotAWorkflowOrPanelDependency(t *testing.T) {
	const panelPrivate = "github.com/AviaryDevs/solovey-ui" + "/internal/ops/sshbroker"
	for _, imported := range []string{helperBinding, nftAdapter, panelPrivate, "github.com/AviaryDevs/solovey-backend/storage/model"} {
		if approvedOwnerImport("service/fronting/workflow_v2.go", imported) {
			t.Errorf("workflow can import %s", imported)
		}
	}
	if approvedOwnerImport(helperEngine, panelPrivate) || !approvedOwnerImport(helperEngine, nftAdapter) {
		t.Fatal("typed execution adapter must use Platform, not the composition's private broker")
	}
}
