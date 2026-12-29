// Closed-loop HTTP/1.1 client for bench_compare.py. Only the local port is configurable.
// Each goroutine warms one socket, waits at the barrier and times complete responses.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

func number(arg string) int {
	n, err := strconv.Atoi(arg)
	if err != nil || n < 1 {
		log.Fatal("expected positive integer")
	}
	return n
}

func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: bench_client port connections warmup_per_conn requests_per_conn")
	}
	port, conns := number(os.Args[1]), number(os.Args[2])
	warm, count := number(os.Args[3]), number(os.Args[4])
	request, err := io.ReadAll(os.Stdin)
	if err != nil || len(request) == 0 {
		log.Fatal("missing request")
	}
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(conns)
	done.Add(conns)
	samples := make([]time.Duration, conns*count)
	for i := 0; i < conns; i++ {
		go func(times []time.Duration) {
			conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
			if err != nil {
				log.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
				log.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			for j := -warm; j < count; j++ {
				if j == 0 {
					ready.Done()
					<-start
				}
				t := time.Now()
				if _, err := conn.Write(request); err != nil {
					log.Fatal(err)
				}
				resp, err := http.ReadResponse(reader, nil)
				if err != nil {
					log.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || string(body) != "ok\n" {
					log.Fatalf("unexpected HTTP %d or response body (read error: %v)", resp.StatusCode, err)
				}
				if j >= 0 {
					times[j] = time.Since(t)
				}
			}
			done.Done()
		}(samples[i*count : (i+1)*count])
	}
	ready.Wait()
	t := time.Now()
	close(start)
	done.Wait()
	elapsed := time.Since(t)
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	percentile := func(p int) float64 {
		return float64(samples[(p*len(samples)+99)/100-1]) / float64(time.Millisecond)
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"requests": len(samples), "rps": float64(len(samples)) / elapsed.Seconds(),
		"p50_ms": percentile(50), "p95_ms": percentile(95), "p99_ms": percentile(99),
	}); err != nil {
		log.Fatal(err)
	}
}
