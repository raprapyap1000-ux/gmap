package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ParsePorts parse a given port string (e.g., "80", "1-1024", "80,443,8080") into a slice of integers.
func ParsePorts(portStr string) ([]int, error) {
	var ports []int

	parts := strings.Split(portStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			start, err := strconv.Atoi(rangeParts[0])
			if err != nil {
				return nil, fmt.Errorf("invalid start port: %s", rangeParts[0])
			}
			end, err := strconv.Atoi(rangeParts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid end port: %s", rangeParts[1])
			}
			if start > end {
				return nil, fmt.Errorf("start port must be <= end port in range: %s", part)
			}
			if start < 1 || end > 65535 {
				return nil, fmt.Errorf("port out of range: %s", part)
			}
			for i := start; i <= end; i++ {
				ports = append(ports, i)
			}
		} else {
			port, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("port out of range: %d", port)
			}
			ports = append(ports, port)
		}
	}

	return ports, nil
}

// ParseTargets parses a given target string (IP or CIDR) to a slice of IP addresses.
func ParseTargets(targetStr string) ([]string, error) {
	var ips []string

	if strings.Contains(targetStr, "/") {
		ip, ipNet, err := net.ParseCIDR(targetStr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR: %v", err)
		}

		for ip := ip.Mask(ipNet.Mask); ipNet.Contains(ip); incIP(ip) {
			ips = append(ips, ip.String())
		}
		// Remove network address and broadcast address if it's an IPv4 /24 or similar,
		// though for a scanner it's sometimes debatable. Let's keep it simple for now,
		// or explicitly filter them out if needed.
		if len(ips) > 2 {
			ips = ips[1 : len(ips)-1]
		}
	} else {
		ip := net.ParseIP(targetStr)
		if ip == nil {
			// Could be a hostname, try resolving
			resolvedIPs, err := net.LookupIP(targetStr)
			if err != nil || len(resolvedIPs) == 0 {
				return nil, fmt.Errorf("invalid IP or Hostname: %s", targetStr)
			}
			return []string{resolvedIPs[0].String()}, nil
		}
		ips = append(ips, ip.String())
	}

	return ips, nil
}

// incIP increments an IP address.
func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
