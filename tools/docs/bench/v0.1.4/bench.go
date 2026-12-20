// Fixed local workload. No configurable destinations, no proxy environment.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const front = "127.0.0.1:18880"
const base = "http://" + front

var body = bytes.Repeat([]byte("X"), 1024)
var calls atomic.Int64

func check(ok bool, x ...any) {
	if !ok {
		panic(fmt.Sprint(x...))
	}
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func emit(m map[string]any)   { must(json.NewEncoder(os.Stdout).Encode(m)) }
func read(name string) string { b, e := os.ReadFile(name); must(e); return string(b) }
func config(profile string) string {
	mod, zone, pol, loc := "", "", "", ""
	if profile != "bare" && profile != "exact" {
		mod = "load_module /usr/lib/nginx/modules/ngx_http_mir4ge_module.so;"
		zone = "include mir4ge/http.conf;"
		pol = "include mir4ge/server.conf;"
	}
	switch profile {
	case "lite":
		pol = `mir4ge zone=mir4ge; mir4ge_action tarpit; mir4ge_notfound 50/10s score=5;
 include mir4ge/rules/traps-common.conf;
 include mir4ge/rules/traps-appliances.conf;
 include mir4ge/rules/scanners-ua.conf;
 include mir4ge/local/secret-traps.conf;
 include mir4ge/local/breadcrumbs.conf;`
	case "exact", "observe", "enforce":
		// The same locations serve static misses for all three variants.
		loc = `location = /.env { root /tmp/empty; }
 location = /.git/config { root /tmp/empty; }`
		if profile != "exact" {
			zone = "mir4ge_zone zone=z:10m threshold=20 window=10m ban=5m;"
			pol = `mir4ge zone=z; mir4ge_action deny;
 mir4ge_trap = /.env score=10;
 mir4ge_trap = /.git/config score=10;`
			if profile == "observe" {
				pol += "mir4ge_dry_run on;"
			}
		}
	case "bare", "full":
	default:
		panic(profile)
	}
	return mod + `
worker_processes 2;
error_log stderr crit;
pid /tmp/bench.pid;
pcre_jit on;
events { worker_connections 1024; }
http {
 access_log off;
 keepalive_requests 1000000;
 keepalive_timeout 60s;
 ` + zone + `
 upstream app { server 127.0.0.1:18881; keepalive 64; }
 server {
 listen ` + front + `;
 set_real_ip_from 127.0.0.1;
 real_ip_header X-Forwarded-For;
 ` + pol + "\n" + loc + `
 location = /static.bin { root /tmp; }
 location / { proxy_http_version 1.1; proxy_set_header Connection ""; proxy_pass http://app; }
 }
}`
}

type server struct {
	cmd      *exec.Cmd
	children string
}

func start(profile string) *server {
	file := "/etc/nginx/bench.conf"
	must(os.WriteFile(file, []byte(config(profile)), 0644))
	cmd := exec.Command("nginx", "-c", file, "-g", "daemon off;")
	if os.Getenv("PIN") == "1" {
		cmd = exec.Command("taskset", "-c", "0,1", "nginx", "-c", file, "-g", "daemon off; worker_cpu_affinity 01 10;")
	}
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	pid := cmd.Process.Pid
	path := fmt.Sprintf("/proc/%d/task/%d/children", pid, pid)
	for i := 0; i < 200; i++ {
		time.Sleep(10 * time.Millisecond)
		b, _ := os.ReadFile(path)
		if len(strings.Fields(string(b))) == 2 {
			c, e := net.DialTimeout("tcp", front, 200*time.Millisecond)
			if e == nil {
				c.Close()
				if os.Getenv("PIN") == "1" {
					time.Sleep(30 * time.Millisecond)
					cores := map[string]bool{}
					for _, child := range strings.Fields(string(b)) {
						for _, line := range strings.Split(read("/proc/"+child+"/status"), "\n") {
							if strings.HasPrefix(line, "Cpus_allowed_list:") {
								cores[strings.Fields(line)[1]] = true
							}
						}
					}
					check(cores["0"] && cores["1"], "bad cpu affinity", cores)
				}
				return &server{cmd, path}
			}
		}
	}
	panic("nginx did not start")
}
func (s *server) stop() { must(s.cmd.Process.Signal(syscall.SIGQUIT)); must(s.cmd.Wait()) }
func (s *server) cpu() (string, int64) {
	p := read(s.children)
	check(len(strings.Fields(p)) == 2, "worker count ", p)
	var ticks int64
	for _, pid := range strings.Fields(p) {
		fields := strings.Fields(read("/proc/" + pid + "/stat"))
		for _, idx := range []int{13, 14} {
			n, e := strconv.ParseInt(fields[idx], 10, 64)
			must(e)
			ticks += n
		}
	}
	return p, ticks
}
func client() *http.Client {
	return &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64, DisableCompression: true}, Timeout: 35 * time.Second}
}
func req(path, ip string) *http.Request {
	r, e := http.NewRequest("GET", base+path, nil)
	must(e)
	r.Header.Set("X-Forwarded-For", ip)
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/json,*/*")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	r.Header.Set("Accept-Encoding", "identity")
	r.Header.Set("Referer", base+"/home")
	return r
}
func fetch(c *http.Client, r *http.Request) (int, int64) {
	resp, e := c.Do(r)
	must(e)
	n, e := io.Copy(io.Discard, resp.Body)
	must(e)
	must(resp.Body.Close())
	return resp.StatusCode, n
}
func load(c *http.Client, path string, d time.Duration) ([]int64, float64) {
	const clients = 16
	done := make(chan []int64, clients)
	release := make(chan struct{})
	ready := make(chan struct{}, clients)
	var end time.Time
	for i := 1; i <= clients; i++ {
		go func(i int) {
			r := req(path, fmt.Sprintf("192.0.2.%d", i))
			a := make([]int64, 0, 60000)
			ready <- struct{}{}
			<-release
			for time.Now().Before(end) {
				t := time.Now()
				code, n := fetch(c, r)
				a = append(a, time.Since(t).Nanoseconds())
				check(code == 200 && n == 1024, code, n)
			}
			done <- a
		}(i)
	}
	for i := 0; i < clients; i++ {
		<-ready
	}
	t := time.Now()
	end = t.Add(d)
	close(release)
	var chunks [][]int64
	for i := 0; i < clients; i++ {
		chunks = append(chunks, <-done)
	}
	dt := time.Since(t).Seconds()
	var a []int64
	for _, v := range chunks {
		a = append(a, v...)
	}
	return a, dt
}
func perf(round int, p, work string) {
	fmt.Fprintln(os.Stderr, "round", round, p, work)
	s := start(p)
	defer s.stop()
	c := client()
	defer c.CloseIdleConnections()
	path := "/static.bin?item=42&lang=en"
	if work == "proxy" {
		path = "/proxy?item=42&lang=en"
	}
	load(c, path, time.Second)
	calls.Store(0)
	pid, cpu := s.cpu()
	samples, elapsed := load(c, path, 4*time.Second)
	pid2, cpu2 := s.cpu()
	check(pid == pid2, "worker restart")
	n := len(samples)
	check(n > 0 && ((work == "proxy" && calls.Load() == int64(n)) || (work == "static" && calls.Load() == 0)), "backend mismatch")
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	pct := func(q int) float64 { return float64(samples[(n*q+99)/100-1]) / 1e6 }
	emit(map[string]any{"kind": "perf", "work": work, "profile": p, "round": round, "requests": n, "seconds": elapsed, "rps": float64(n) / elapsed, "cpu_us": float64(cpu2-cpu) * 1e4 / float64(n), "p50_ms": pct(50), "p95_ms": pct(95), "p99_ms": pct(99), "backend": calls.Load()})
}
func matrix(p string) {
	fmt.Fprintln(os.Stderr, "functional test", p)
	s := start(p)
	defer s.stop()
	c := client()
	defer c.CloseIdleConnections()
	calls.Store(0)
	seen := map[int]int{}
	for i := 1; i <= 100; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		for _, path := range []string{"/.env", "/.git/config"} {
			status, _ := fetch(c, req(path, ip))
			check(status == 404, "trap ", status)
		}
		follow := req("/sample-missing", ip)
		visitor := req("/visitor", fmt.Sprintf("192.0.2.%d", i))
		for j := 0; j < 98; j++ {
			code, _ := fetch(c, follow)
			seen[code]++
			if j%10 == 0 {
				v, n := fetch(c, visitor)
				check(v == 200 && n == 1024, "visitor ", v, n)
			}
		}
	}
	upstream := calls.Load() - 1000
	if p == "enforce" {
		check(seen[403] == 9800 && upstream == 0, "deny ", seen, upstream)
	} else {
		check(seen[404] == 9800 && upstream == 9800, "observe ", seen, upstream)
	}
	// A legitimate visitor reusing one banned IP and a client switching to a new IP.
	same, _ := fetch(c, req("/visitor", "198.51.100.1"))
	fresh, _ := fetch(c, req("/sample-missing", "203.0.113.1"))
	check(fresh == 404 && ((p == "enforce" && same == 403) || (p != "enforce" && same == 200)), same, fresh)
	emit(map[string]any{"kind": "matrix", "profile": p, "trap404": 200, "follow_codes": seen, "upstream_follow": upstream, "visitors200": 1000, "same_ip": same, "new_ip": fresh})
}
func demo() {
	fmt.Fprintln(os.Stderr, "default demo")
	s := start("full")
	defer s.stop()
	c := client()
	defer c.CloseIdleConnections()
	calls.Store(0)
	code, n := fetch(c, req("/.env", "198.51.100.201"))
	check(code == 200 && n > 100 && calls.Load() == 0, "decoy", code, n)
	// A fresh connection prevents Go's retry on an idle reused socket.
	scan := client()
	defer scan.CloseIdleConnections()
	t := time.Now()
	waiting := make(chan error, 1)
	go func() {
		resp, e := scan.Do(req("/visitor", "198.51.100.201"))
		if resp != nil {
			resp.Body.Close()
		}
		waiting <- e
	}()
	time.Sleep(500 * time.Millisecond)
	before := time.Now()
	v, _ := fetch(c, req("/visitor", "192.0.2.201"))
	ms := float64(time.Since(before).Microseconds()) / 1000
	e := <-waiting
	delay := time.Since(t).Seconds()
	check(e != nil && strings.HasSuffix(e.Error(), "EOF") && v == 200 && calls.Load() == 1 && delay >= 14.9 && delay < 32, "unexpected demo ", e, delay, v, calls.Load())
	emit(map[string]any{"kind": "demo", "decoy_status": code, "decoy_bytes": n, "visitor_ms": ms, "visitor_status": v, "end": "EOF", "wait_seconds": delay, "backend": calls.Load()})
}
func main() {
	runtime.GOMAXPROCS(6)
	must(os.WriteFile("/tmp/static.bin", body, 0644))
	must(os.Mkdir("/tmp/empty", 0755))
	l, e := net.Listen("tcp", "127.0.0.1:18881")
	must(e)
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/proxy" {
			time.Sleep(5 * time.Millisecond)
		}
		if r.URL.Path == "/sample-missing" {
			w.WriteHeader(404)
		}
		w.Write(body)
	}))
	for _, p := range []string{"exact", "observe", "enforce"} {
		matrix(p)
	}
	for i, seq := range []string{"BLF", "FLB", "LFB", "BFL", "FBL", "LBF"} {
		work := []string{"static", "proxy"}
		if i%2 == 1 {
			work = []string{"proxy", "static"}
		}
		for _, w := range work {
			for _, id := range seq {
				perf(i+1, map[rune]string{'B': "bare", 'L': "lite", 'F': "full"}[id], w)
			}
		}
	}
	demo()
	fmt.Fprintln(os.Stderr, "all checks passed")
}
