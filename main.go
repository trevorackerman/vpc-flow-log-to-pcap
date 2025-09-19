package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Printf("Usage: %s <flowlog.txt> <output.pcap>\n", os.Args[0])
		os.Exit(1)
	}

	infile := os.Args[1]
	outfile := os.Args[2]

	// Open flow log file
	file, err := os.Open(infile)
	if err != nil {
		log.Fatalf("Error opening flow log file: %v", err)
	}
	defer file.Close()

	// Create output PCAP
	f, err := os.Create(outfile)
	if err != nil {
		log.Fatalf("Error creating output PCAP: %v", err)
	}
	defer f.Close()

	// Write PCAP global header
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		log.Fatalf("Error writing PCAP header: %v", err)
	}

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Skip comment/header lines
		if !('0' <= line[0] && line[0] <= '9') {
			continue
		}

		// Split by whitespace
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		// Typical VPC Flow Log default format:
		// version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
		srcIP := fields[3]
		if srcIP == "-" {
			continue
		}

		dstIP := fields[4]
		srcPort, _ := strconv.Atoi(fields[5])
		dstPort, _ := strconv.Atoi(fields[6])
		proto := fields[7]
		packetCount, _ := strconv.Atoi(fields[8])

		if packetCount == 0 {
			packetCount = 1
		}

		// Create a few synthetic packets
		for i := 0; i < packetCount && i < 5; i++ {
			buf := gopacket.NewSerializeBuffer()
			opts := gopacket.SerializeOptions{
				FixLengths:       true,
				ComputeChecksums: true,
			}

			eth := &layers.Ethernet{
				SrcMAC:       []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01},
				DstMAC:       []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02},
				EthernetType: layers.EthernetTypeIPv4,
			}

			ip := &layers.IPv4{
				SrcIP:    parseIP(srcIP),
				DstIP:    parseIP(dstIP),
				Version:  4,
				TTL:      64,
				Protocol: layers.IPProtocolTCP,
			}

			var transport gopacket.SerializableLayer

			switch proto {
			case "6": // TCP
				transport = &layers.TCP{
					SrcPort: layers.TCPPort(srcPort),
					DstPort: layers.TCPPort(dstPort),
					Seq:     uint32(i + 1),
				}
				transport.(*layers.TCP).SetNetworkLayerForChecksum(ip)
			case "17": // UDP
				transport = &layers.UDP{
					SrcPort: layers.UDPPort(srcPort),
					DstPort: layers.UDPPort(dstPort),
				}
				transport.(*layers.UDP).SetNetworkLayerForChecksum(ip)
			default: // Other protocols -> just IP
				transport = nil
			}

			if transport != nil {
				err = gopacket.SerializeLayers(buf, opts, eth, ip, transport, gopacket.Payload([]byte("synthetic packet")))
			} else {
				err = gopacket.SerializeLayers(buf, opts, eth, ip, gopacket.Payload([]byte("synthetic packet")))
			}
			if err != nil {
				log.Printf("Error serializing packet: %v", err)
				continue
			}

			ci := gopacket.CaptureInfo{
				Timestamp:     time.Now(),
				CaptureLength: len(buf.Bytes()),
				Length:        len(buf.Bytes()),
			}
			if err := w.WritePacket(ci, buf.Bytes()); err != nil {
				log.Printf("Error writing packet: %v", err)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		log.Fatalf("Scanner error: %v", err)
	}

	fmt.Printf("Done. Wrote synthetic packets to %s\n", outfile)
}

// parseIP converts dotted string into net.IP (as 4 bytes)
func parseIP(s string) []byte {
	var b [4]byte
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return []byte{0, 0, 0, 0}
	}
	for i := 0; i < 4; i++ {
		val, _ := strconv.Atoi(parts[i])
		b[i] = byte(val)
	}
	return b[:]
}
