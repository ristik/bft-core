// Command check-core-imports checks the tracked core Go import graph.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"
)

const module = "github.com/unicitynetwork/bft-core"
const geth = "github.com/ethereum/go-ethereum"

type edge struct {
	from token.Position
	to   string
}

func inTree(importPath, root string) bool {
	return importPath == root || strings.HasPrefix(importPath, root+"/")
}

func prohibited(importPath string) bool {
	return inTree(importPath, module+"/evm") || inTree(importPath, geth)
}

type importer struct {
	pkg  string
	link edge
}

// routesToForbidden walks back from forbidden packages. Each importing package
// keeps its first hop on a shortest path to a forbidden import.
func routesToForbidden(reverse map[string][]importer, targets []string) map[string]edge {
	routes := map[string]edge{}
	for i := 0; i < len(targets); i++ {
		for _, from := range reverse[targets[i]] {
			if _, seen := routes[from.pkg]; seen || prohibited(from.pkg) {
				continue
			}
			routes[from.pkg] = from.link
			targets = append(targets, from.pkg)
		}
	}
	return routes
}

func scan() (bool, error) {
	out, err := exec.Command("git", "ls-files", "-z", "--", "*.go").Output()
	if err != nil {
		return false, fmt.Errorf("list tracked Go files: %w", err)
	}

	files := token.NewFileSet()
	reverse := map[string][]importer{}
	var targets []string
	seenTargets := map[string]bool{}
	var roots []edge
	count := 0
	for _, nameBytes := range bytes.Split(out, []byte{0}) {
		if len(nameBytes) == 0 {
			continue
		}
		name := string(nameBytes)
		core := strings.HasPrefix(name, "core/")
		test := strings.HasSuffix(name, "_test.go")
		if !core && test {
			continue
		}
		file, err := parser.ParseFile(files, name, nil, parser.ImportsOnly)
		if err != nil {
			return false, err
		}
		pkg := module
		if dir := path.Dir(name); dir != "." {
			pkg += "/" + dir
		}
		if core {
			count++
		}
		for _, spec := range file.Imports {
			target, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return false, fmt.Errorf("%s: %w", files.Position(spec.Pos()), err)
			}
			link := edge{from: files.Position(spec.Pos()), to: target}
			if !test && (inTree(target, module) || prohibited(target)) {
				reverse[target] = append(reverse[target], importer{pkg: pkg, link: link})
				if prohibited(target) && !seenTargets[target] {
					targets = append(targets, target)
					seenTargets[target] = true
				}
			}
			if core {
				roots = append(roots, link)
			}
		}
	}

	start := time.Now()
	routes := routesToForbidden(reverse, targets)
	clean := true
	var diagnostics strings.Builder
	for _, root := range roots {
		if _, found := routes[root.to]; !found && !prohibited(root.to) {
			continue
		}
		clean = false
		fmt.Fprintf(&diagnostics, "%s imports %s\n", root.from, root.to)
		for next, found := routes[root.to]; found; next, found = routes[next.to] {
			fmt.Fprintf(&diagnostics, "  -> %s imports %s\n", next.from, next.to)
		}
	}
	fmt.Fprint(os.Stderr, diagnostics.String())
	fmt.Printf("Core import scan: %d files, import graph checked in %s\n", count, time.Since(start).Round(time.Millisecond))
	return clean, nil
}

func main() {
	reportOnly := flag.Bool("report-only", false, "report forbidden imports without failing for them")
	flag.Parse()
	start := time.Now()
	clean, err := scan()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Core import scan total: %s\n", time.Since(start).Round(time.Millisecond))
	if !clean && !*reportOnly {
		os.Exit(1)
	}
}
