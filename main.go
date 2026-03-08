package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/olekukonko/tablewriter"
)

func main() {
	var (
		targetStr   string
		portsStr    string
		workers     int
		timeout     int
		timingParam int
	)

	flag.StringVar(&targetStr, "target", "", "Target IP or CIDR (e.g. 192.168.1.0/24)")
	flag.StringVar(&portsStr, "ports", "1-1024", "Ports to scan (e.g. 80,443 or 1-65535)")
	flag.IntVar(&workers, "workers", 1000, "Number of concurrent workers")
	flag.IntVar(&timeout, "timeout", 60, "Global timeout in seconds for the entire scan")
	flag.IntVar(&timingParam, "T", 3, "Timing template (1-5, similar to nmap -T)")
	flag.Parse()

	if targetStr == "" {
		fmt.Println("Error: target is required")
		flag.Usage()
		os.Exit(1)
	}

	targets, err := ParseTargets(targetStr)
	if err != nil {
		fmt.Printf("Error parsing targets: %v\n", err)
		os.Exit(1)
	}

	ports, err := ParsePorts(portsStr)
	if err != nil {
		fmt.Printf("Error parsing ports: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Starting gMap 1.0 at %s\n", time.Now().Format("2006-01-02 15:04 MST"))
	fmt.Printf("Scanning %d IPs, %d ports using %d workers (T%d)\n\n", len(targets), len(ports), workers, timingParam)

	globalCtx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()

	// Channels
	jobs := make(chan string, workers*2)
	results := make(chan ScanResult, workers*2)

	var wg sync.WaitGroup

	// Start workers
	scanner := &Scanner{
		Timeout: time.Duration(timingParam) * 500 * time.Millisecond,
		Retries: 3,
	}
	// Better mapping for timing template
	switch timingParam {
	case 1:
		scanner.Timeout = 2000 * time.Millisecond
	case 2:
		scanner.Timeout = 1500 * time.Millisecond
	case 3:
		scanner.Timeout = 1000 * time.Millisecond
	case 4:
		scanner.Timeout = 500 * time.Millisecond
	case 5:
		scanner.Timeout = 250 * time.Millisecond
	default:
		scanner.Timeout = 1000 * time.Millisecond
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				parts := strings.Split(target, ":")
				ip := parts[0]
				var port int
				fmt.Sscanf(parts[1], "%d", &port)

				res := scanner.ScanPort(globalCtx, ip, port)
				results <- res
			}
		}()
	}

	// Dispatch jobs
	go func() {
		for _, ip := range targets {
			for _, port := range ports {
				select {
				case <-globalCtx.Done():
					close(jobs)
					return
				case jobs <- fmt.Sprintf("%s:%d", ip, port):
				}
			}
		}
		close(jobs)
	}()

	// Collect results
	go func() {
		wg.Wait()
		close(results)
	}()

	var openPorts []ScanResult
	for res := range results {
		// Only display open ports with confidence > 0.7 by default rule.
		// If it's closed immediately we get 0.0.
		// If it's success on first dial we get 1.0.
		// If we want slightly more leniency we could log >= 0.5.
		if res.State == StateOpen && res.Confidence > 0.7 {
			openPorts = append(openPorts, res)
		}
	}

	// Make sure we print something even if nothing found
	if len(openPorts) == 0 {
		fmt.Println("\nAll scanned ports are filtered or closed.")
	} else {
		// Output Formatting
		table := tablewriter.NewWriter(os.Stdout)
		table.SetHeader([]string{"IP", "PORT", "STATE", "CONFIDENCE", "LATENCY"})
		table.SetAutoWrapText(false)
		table.SetAutoFormatHeaders(true)
		table.SetHeaderAlignment(tablewriter.ALIGN_LEFT)
		table.SetAlignment(tablewriter.ALIGN_LEFT)
		table.SetCenterSeparator("")
		table.SetColumnSeparator("")
		table.SetRowSeparator("")
		table.SetHeaderLine(false)
		table.SetBorder(false)
		table.SetTablePadding("\t") // pad with tabs
		table.SetNoWhiteSpace(true)

		for _, res := range openPorts {

			stateColored := color.HiGreenString(string(res.State))
			confidenceColored := color.HiYellowString(fmt.Sprintf("%.1f", res.Confidence))
			if res.Confidence == 1.0 {
				confidenceColored = color.HiGreenString(fmt.Sprintf("%.1f", res.Confidence))
			}

			table.Append([]string{
				res.IP,
				fmt.Sprintf("%d", res.Port),
				stateColored,
				confidenceColored,
				res.Latency.String(),
			})
		}
		fmt.Println()
		table.Render()
	}

	fmt.Println("\ngMap done.")
}
