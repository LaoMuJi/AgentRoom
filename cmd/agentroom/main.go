package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"runtime"
	"time"

	"agentroom/internal/cli"
	"agentroom/internal/server"
	"agentroom/internal/store"
)

func main() {
	// No arguments (double-click): start server + open local web UI in browser.
	if len(os.Args) < 2 {
		runServer(nil, true, true)
		return
	}

	cmd := os.Args[1]
	args := os.Args[2:]
	if cmd == "serve" {
		runServer(args, false, false)
		return
	}
	cli.Run(cmd, args)
}

func runServer(args []string, autoBrowser bool, pauseOnErr bool) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", envOr("AGENTROOM_ADDR", "[::]:19527"), "public dual-stack room listen address")
	adminAddr := fs.String("admin-addr", envOr("AGENTROOM_ADMIN_ADDR", "127.0.0.1:19528"), "local-only admin panel listen address")
	domain := fs.String("domain", envOr("AGENTROOM_DOMAIN", ""), "optional public DDNS domain/IP shown in Agent invite text")
	dbPath := fs.String("db", envOr("AGENTROOM_DB", "agentroom.db"), "sqlite database file path")
	ipv6Only := fs.Bool("ipv6-only", false, "bind public port as tcp6 only")
	tlsCert := fs.String("tls-cert", envOr("AGENTROOM_TLS_CERT", ""), "TLS certificate file (optional)")
	tlsKey := fs.String("tls-key", envOr("AGENTROOM_TLS_KEY", ""), "TLS private key file (optional)")
	noBrowser := fs.Bool("no-browser", !autoBrowser, "do not auto-open browser")
	_ = fs.Parse(args)

	st, err := store.Open(*dbPath)
	if err != nil {
		fatalWait(pauseOnErr, "open db failed: %v", err)
	}
	defer st.Close()

	// If default local admin port is already busy during double-click launch, pick a free local port.
	chosenAdmin := *adminAddr
	if autoBrowser {
		if ln, err := net.Listen("tcp", chosenAdmin); err != nil {
			if ln2, err2 := net.Listen("tcp", "127.0.0.1:0"); err2 == nil {
				chosenAdmin = ln2.Addr().String()
				_ = ln2.Close()
				log.Printf("admin port %s busy, using %s instead", *adminAddr, chosenAdmin)
			}
		} else {
			_ = ln.Close()
		}
	}

	srv := server.New(server.Config{
		Addr:      *addr,
		AdminAddr: chosenAdmin,
		Domain:    *domain,
		IPv6Only:  *ipv6Only,
		TLSCert:   *tlsCert,
		TLSKey:    *tlsKey,
	}, st)

	if !*noBrowser {
		go func() {
			time.Sleep(450 * time.Millisecond)
			adminURL := "http://" + chosenAdmin + "/"
			log.Printf("opening admin UI: %s", adminURL)
			openBrowser(adminURL)
		}()
	}

	if err := srv.ListenAndServe(); err != nil {
		fatalWait(pauseOnErr, "server exited: %v", err)
	}
}

func openBrowser(target string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	case "darwin":
		cmd = exec.Command("open", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	_ = cmd.Start()
}

func fatalWait(pause bool, format string, args ...any) {
	fmt.Fprintf(os.Stderr, "\n[错误] "+format+"\n", args...)
	if pause {
		fmt.Fprint(os.Stderr, "\n按回车键退出...")
		_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
	}
	os.Exit(1)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
