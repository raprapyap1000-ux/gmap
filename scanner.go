package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// PortState defines the state of a port.
type PortState string

const (
	StateOpen     PortState = "Open"
	StateClosed   PortState = "Closed"
	StateFiltered PortState = "Filtered"
)

// ScanResult holds the result of scanning a single port.
type ScanResult struct {
	IP         string
	Port       int
	State      PortState
	Confidence float64
	Latency    time.Duration
}

// Scanner struct to hold shared scanning configuration.
type Scanner struct {
	Timeout   time.Duration
	Retries   int
	Threshold float64
}

// NewScanner initializes a Scanner based on the timing template (T1 to T5, similar to nmap).
func NewScanner(template int) *Scanner {
	var timeout time.Duration
	switch template {
	case 1:
		timeout = 2000 * time.Millisecond
	case 2:
		timeout = 1500 * time.Millisecond
	case 3:
		timeout = 1000 * time.Millisecond
	case 4:
		timeout = 500 * time.Millisecond
	case 5:
		timeout = 250 * time.Millisecond
	default:
		timeout = 1000 * time.Millisecond // Default is T3
	}

	return &Scanner{
		Timeout:   timeout,
		Retries:   3,
		Threshold: 0.7, // Only report > 0.7
	}
}

// worker function for the goroutine pool to process scan jobs.
func (s *Scanner) worker(ctx context.Context, jobs <-chan string, results chan<- ScanResult, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case target, ok := <-jobs:
			if !ok {
				return
			}
			parts := strings.Split(target, ":")
			if len(parts) != 2 {
				continue
			}
			ip := parts[0]
			portStr := parts[1]
			var port int
			fmt.Sscanf(portStr, "%d", &port)

			res := s.ScanPort(ctx, ip, port)
			results <- res
		}
	}
}

// ScanPort attempts to connect to a specific port on an IP, applying adaptive retransmission and confidence scoring.
func (s *Scanner) ScanPort(ctx context.Context, ip string, port int) ScanResult {
	target := fmt.Sprintf("%s:%d", ip, port)
	timeout := s.Timeout

	result := ScanResult{
		IP:         ip,
		Port:       port,
		State:      StateFiltered,
		Confidence: 0.0,
		Latency:    0,
	}

	var startTime time.Time

	for attempt := 1; attempt <= s.Retries; attempt++ {
		startTime = time.Now()

		// Use DialContext to connect
		dialer := net.Dialer{Timeout: timeout}
		conn, err := dialer.DialContext(ctx, "tcp", target)

		latency := time.Since(startTime)

		if err == nil {
			// Success!
			conn.Close()
			result.State = StateOpen
			result.Latency = latency

			// Score calculation
			if attempt == 1 {
				result.Confidence = 1.0 // Immediate success
			} else {
				result.Confidence = 0.5 // Success but took retries
			}
			return result
		}

		if strings.Contains(err.Error(), "connection refused") {
			// RST received
			result.State = StateClosed
			result.Confidence = 0.0
			return result
		}

		if strings.Contains(err.Error(), "i/o timeout") || strings.Contains(err.Error(), "context deadline exceeded") {
			// Timeout (Filtered)
			if attempt == s.Retries {
				result.State = StateFiltered
				result.Confidence = 0.2
				return result
			}
			// Adaptive Retransmission: Increase context timeout for the next attempt
			timeout = time.Duration(float64(timeout) * 1.5)
		} else {
			// Other network error
			result.State = StateClosed
			result.Confidence = 0.0
			return result
		}
	}

	return result
}
