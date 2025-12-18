package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"hash/crc32"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ANSI Color codes for beautiful TUI
const (
	ColorReset   = "\033[0m"
	ColorBold    = "\033[1m"
	ColorDim     = "\033[2m"
	
	// Colors
	ColorRed     = "\033[31m"
	ColorGreen   = "\033[32m"
	ColorYellow  = "\033[33m"
	ColorBlue    = "\033[34m"
	ColorMagenta = "\033[35m"
	ColorCyan    = "\033[36m"
	ColorWhite   = "\033[37m"
	
	// Bright colors
	ColorBrightGreen  = "\033[92m"
	ColorBrightBlue   = "\033[94m"
	ColorBrightCyan   = "\033[96m"
	ColorBrightWhite  = "\033[97m"
)

const (
	DISCOVERY_PORT     = 53000
	BASE_PORT          = 9000
	INITIAL_BALANCE    = 100
	GENESIS_PREV_HASH  = ""
	TIME_TOLERANCE_SEC = 300 // 5 minutes
)

type Keys struct {
	PrivateKey  string `json:"private_key"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

type Block struct {
	Index          uint64 `json:"index"`
	SenderPubkey   string `json:"sender_pubkey"`
	ReceiverPubkey string `json:"receiver_pubkey"`
	Amount         uint64 `json:"amount"`
	Timestamp      int64  `json:"timestamp"`
	Nonce          string `json:"nonce"`
	PrevHash       string `json:"prev_hash"`
	TxID           string `json:"txid"`
	Signature      string `json:"signature"`
}

type State struct {
	Balance        uint64            `json:"balance"`
	LastSenderHash map[string]string `json:"last_sender_hash"`
	NextIndex      uint64            `json:"next_index"`
}

type Peer struct {
	Name        string `json:"name"`
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

type DiscoveryRequest struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Port        int    `json:"port"`
}

type DiscoveryResponse struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

type Wallet struct {
	name        string
	keys        Keys
	state       State
	ledger      []Block
	tcpPort     int
	tcpListener net.Listener
	udpConn     *net.UDPConn
	mu          sync.RWMutex
	dataDir     string
}

func main() {
	walletName := flag.String("wallet", "", "Wallet name (required)")
	flag.Parse()

	if *walletName == "" {
		fmt.Printf("%sUsage: %s./wallet --wallet <name>%s\n", ColorYellow, ColorBold, ColorReset)
		os.Exit(1)
	}

	wallet, err := NewWallet(*walletName)
	if err != nil {
		fmt.Printf("%sError creating wallet: %v%s\n", ColorRed, err, ColorReset)
		os.Exit(1)
	}

	if err := wallet.Start(); err != nil {
		fmt.Printf("%sError starting wallet: %v%s\n", ColorRed, err, ColorReset)
		os.Exit(1)
	}

	wallet.RunInteractiveShell()
}

func NewWallet(name string) (*Wallet, error) {
	dataDir := filepath.Join("wallets", name)
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create data directory: %v", err)
	}

	w := &Wallet{
		name:    name,
		tcpPort: calculatePort(name),
		dataDir: dataDir,
		state: State{
			LastSenderHash: make(map[string]string),
			NextIndex:      0,
		},
	}

	if err := w.loadOrCreateKeys(); err != nil {
		return nil, err
	}

	if err := w.loadState(); err != nil {
		return nil, err
	}

	if err := w.loadLedger(); err != nil {
		return nil, err
	}

	return w, nil
}

func calculatePort(name string) int {
	hash := crc32.ChecksumIEEE([]byte(name))
	return BASE_PORT + int(hash%800)
}

func (w *Wallet) loadOrCreateKeys() error {
	keysPath := filepath.Join(w.dataDir, "keys.json")

	if _, err := os.Stat(keysPath); os.IsNotExist(err) {
		// Generate new keys
		pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("failed to generate keys: %v", err)
		}

		fingerprint := generateFingerprint(pubKey)

		w.keys = Keys{
			PrivateKey:  base64.StdEncoding.EncodeToString(privKey),
			PublicKey:   base64.StdEncoding.EncodeToString(pubKey),
			Fingerprint: fingerprint,
		}

		// Set initial balance
		w.state.Balance = INITIAL_BALANCE

		if err := w.saveKeys(); err != nil {
			return err
		}

		fmt.Printf("╭─ New Wallet Created ───────────────────────────────────╮\n")
		fmt.Printf("│ Name: %s                                            │\n", w.name)
		fmt.Printf("│ ID: %s                                              │\n", w.keys.Fingerprint)
		fmt.Printf("│ Initial Balance: %d tokens                          │\n", INITIAL_BALANCE)
		fmt.Printf("╰────────────────────────────────────────────────────────╯\n")
	} else {
		// Load existing keys
		data, err := os.ReadFile(keysPath)
		if err != nil {
			return fmt.Errorf("failed to read keys: %v", err)
		}

		if err := json.Unmarshal(data, &w.keys); err != nil {
			return fmt.Errorf("failed to parse keys: %v", err)
		}

		fmt.Printf("%s╭─ Wallet Loaded ────────────────────────────────────────╮%s\n", ColorBrightGreen, ColorReset)
		fmt.Printf("%s│ Name: %s%s%s                                            │%s\n", ColorBrightGreen, ColorBold, w.name, ColorReset, ColorBrightGreen)
		fmt.Printf("%s│ ID: %s%s%s                                              │%s\n", ColorBrightGreen, ColorCyan, w.keys.Fingerprint, ColorReset, ColorBrightGreen)
		fmt.Printf("%s╰────────────────────────────────────────────────────────╯%s\n", ColorBrightGreen, ColorReset)
	}

	return nil
}

func (w *Wallet) saveKeys() error {
	data, err := json.MarshalIndent(w.keys, "", "  ")
	if err != nil {
		return err
	}

	keysPath := filepath.Join(w.dataDir, "keys.json")
	return os.WriteFile(keysPath, data, 0600)
}

func (w *Wallet) loadState() error {
	statePath := filepath.Join(w.dataDir, "state.json")

	if _, err := os.Stat(statePath); os.IsNotExist(err) {
		// If no state file exists and we have keys, set initial balance
		if w.state.Balance == 0 {
			w.state.Balance = INITIAL_BALANCE
		}
		return w.saveState()
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		return fmt.Errorf("failed to read state: %v", err)
	}

	if err := json.Unmarshal(data, &w.state); err != nil {
		return fmt.Errorf("failed to parse state: %v", err)
	}

	return nil
}

func (w *Wallet) saveState() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	data, err := json.MarshalIndent(w.state, "", "  ")
	if err != nil {
		return err
	}

	statePath := filepath.Join(w.dataDir, "state.json")
	return os.WriteFile(statePath, data, 0644)
}

func (w *Wallet) loadLedger() error {
	ledgerPath := filepath.Join(w.dataDir, "ledger.json")

	if _, err := os.Stat(ledgerPath); os.IsNotExist(err) {
		w.ledger = []Block{}
		return w.saveLedger()
	}

	data, err := os.ReadFile(ledgerPath)
	if err != nil {
		return fmt.Errorf("failed to read ledger: %v", err)
	}

	if err := json.Unmarshal(data, &w.ledger); err != nil {
		return fmt.Errorf("failed to parse ledger: %v", err)
	}

	return nil
}

func (w *Wallet) saveLedger() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	data, err := json.MarshalIndent(w.ledger, "", "  ")
	if err != nil {
		return err
	}

	ledgerPath := filepath.Join(w.dataDir, "ledger.json")
	return os.WriteFile(ledgerPath, data, 0644)
}

func generateFingerprint(pubKey ed25519.PublicKey) string {
	hash := sha256.Sum256(pubKey)
	return strings.ToUpper(hex.EncodeToString(hash[:2]))
}

func (w *Wallet) Start() error {
	// Start TCP listener
	if err := w.startTCPListener(); err != nil {
		return err
	}

	// Start UDP discovery listener
	if err := w.startUDPListener(); err != nil {
		return err
	}

	fmt.Printf("%sNetwork: %sTCP:%d UDP:%d%s | %sBalance: %d tokens%s\n", 
		ColorCyan, ColorWhite, w.tcpPort, w.tcpPort+1000, ColorReset, ColorGreen, w.state.Balance, ColorReset)

	return nil
}

func (w *Wallet) startTCPListener() error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", w.tcpPort))
	if err != nil {
		return fmt.Errorf("failed to start TCP listener: %v", err)
	}

	w.tcpListener = listener

	go w.handleTCPConnections()
	return nil
}

func (w *Wallet) startUDPListener() error {
	// For localhost testing, we'll use a different approach
	// Each wallet will listen on its own UDP port for direct responses
	// and use broadcast for discovery requests
	udpPort := w.tcpPort + 1000 // Use TCP port + 1000 for UDP
	
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf(":%d", udpPort))
	if err != nil {
		return err
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	w.udpConn = conn

	go w.handleUDPDiscovery()
	return nil
}

func (w *Wallet) handleTCPConnections() {
	for {
		conn, err := w.tcpListener.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "closed") {
				return
			}
			fmt.Printf("[ERROR] TCP accept error: %v\n", err)
			continue
		}

		go w.handleIncomingBlock(conn)
	}
}

func (w *Wallet) handleIncomingBlock(conn net.Conn) {
	defer conn.Close()

	decoder := json.NewDecoder(conn)
	var block Block

	if err := decoder.Decode(&block); err != nil {
		fmt.Printf("[ERROR] Failed to decode incoming block: %v\n", err)
		return
	}

	if err := w.validateAndProcessBlock(&block); err != nil {
		fmt.Printf("[REJECT] Block from %s: %v\n",
			w.getNameFromPubkey(block.SenderPubkey), err)
		return
	}

	senderName := w.getNameFromPubkey(block.SenderPubkey)
	senderFingerprint := generateFingerprint(w.pubkeyFromString(block.SenderPubkey))

	oldBalance := w.state.Balance
	w.mu.Lock()
	w.state.Balance += block.Amount
	newBalance := w.state.Balance
	w.mu.Unlock()

	fmt.Printf("\n╭─ Incoming Transaction ────────────────────────────────╮\n")
	fmt.Printf("│ From: %s (%s)                               │\n", senderName, senderFingerprint)
	fmt.Printf("│ Amount: +%d tokens                                    │\n", block.Amount)
	fmt.Printf("│ TxID: %s                                           │\n", block.TxID[:8])
	fmt.Printf("│ Status: Verified ✓                                   │\n")
	fmt.Printf("│ Balance: %d → %d                                     │\n", oldBalance, newBalance)
	fmt.Printf("╰───────────────────────────────────────────────────────╯\n")

	w.ledger = append(w.ledger, block)
	w.saveLedger()
	w.saveState()
}

func (w *Wallet) validateAndProcessBlock(block *Block) error {
	// Verify signature
	pubKey := w.pubkeyFromString(block.SenderPubkey)
	if pubKey == nil {
		return fmt.Errorf("invalid sender public key")
	}

	canonical := w.getCanonicalBlockData(block)
	signature, err := base64.StdEncoding.DecodeString(block.Signature)
	if err != nil {
		return fmt.Errorf("invalid signature encoding")
	}

	if !ed25519.Verify(pubKey, canonical, signature) {
		return fmt.Errorf("signature verification failed")
	}

	// Verify timestamp
	now := time.Now().Unix()
	if block.Timestamp < now-TIME_TOLERANCE_SEC || block.Timestamp > now+TIME_TOLERANCE_SEC {
		return fmt.Errorf("timestamp out of tolerance")
	}

	// Verify amount
	if block.Amount == 0 {
		return fmt.Errorf("amount must be positive")
	}

	// Verify txid
	expectedTxID := w.calculateTxID(block)
	if block.TxID != expectedTxID {
		return fmt.Errorf("txid mismatch")
	}

	// Verify prev_hash sequence
	w.mu.RLock()
	lastHash, exists := w.state.LastSenderHash[block.SenderPubkey]
	w.mu.RUnlock()

	if exists && lastHash != block.PrevHash {
		return fmt.Errorf("prev_hash mismatch")
	}

	// Update last known hash for this sender
	w.mu.Lock()
	w.state.LastSenderHash[block.SenderPubkey] = block.TxID
	w.mu.Unlock()

	return nil
}

func (w *Wallet) handleUDPDiscovery() {
	buffer := make([]byte, 1024)

	for {
		n, _, err := w.udpConn.ReadFromUDP(buffer)
		if err != nil {
			if strings.Contains(err.Error(), "closed") {
				return
			}
			continue
		}

		var msg map[string]interface{}
		if err := json.Unmarshal(buffer[:n], &msg); err != nil {
			continue
		}

		// Only handle DISCOVER_REQUEST messages in the background listener
		// WALLET_INFO responses are handled in discoverPeers()
		msgType, ok := msg["type"].(string)
		if !ok || msgType != "DISCOVER_REQUEST" {
			continue
		}

		var req DiscoveryRequest
		if err := json.Unmarshal(buffer[:n], &req); err != nil {
			continue
		}

		if req.Type == "DISCOVER_REQUEST" && req.Name != w.name {
			// Respond directly to the sender's UDP port
			senderUDPPort := req.Port + 1000 // Convert TCP port to UDP port
			responseAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", senderUDPPort))
			if err != nil {
				continue
			}

			response := DiscoveryResponse{
				Type:        "WALLET_INFO",
				Name:        w.name,
				IP:          "127.0.0.1",
				Port:        w.tcpPort,
				Fingerprint: w.keys.Fingerprint,
				PublicKey:   w.keys.PublicKey,
			}

			responseData, err := json.Marshal(response)
			if err != nil {
				continue
			}

			// Create a new connection to send the response
			conn, err := net.DialUDP("udp", nil, responseAddr)
			if err != nil {
				continue
			}
			conn.Write(responseData)
			conn.Close()
		}
	}
}

func (w *Wallet) RunInteractiveShell() {
	scanner := bufio.NewScanner(os.Stdin)

	for {
		w.printMenu()
		fmt.Printf("%s> %s", ColorBrightCyan, ColorReset)

		if !scanner.Scan() {
			break
		}

		choice := strings.TrimSpace(scanner.Text())

		switch choice {
		case "1":
			w.sendMoney(scanner)
		case "2":
			w.viewBlockchain()
		case "3":
			w.viewPeers()
		case "4":
			fmt.Println("[EXIT] Shutting down...")
			w.cleanup()
			return
		default:
			fmt.Printf("%sInvalid choice. Please try again.%s\n", ColorRed, ColorReset)
		}
	}
}

func (w *Wallet) printMenu() {
	// Calculate dynamic width based on content
	title := fmt.Sprintf("%s Wallet (%s)", w.name, w.keys.Fingerprint)
	balance := fmt.Sprintf("Balance: %d tokens", w.state.Balance)
	endpoint := fmt.Sprintf("Listening on: 127.0.0.1:%d", w.tcpPort)
	
	// Find longest line to determine box width
	maxLen := len(title)
	if len(balance) > maxLen {
		maxLen = len(balance)
	}
	if len(endpoint) > maxLen {
		maxLen = len(endpoint)
	}
	if maxLen < 40 {
		maxLen = 40
	}
	
	// Add padding
	width := maxLen + 4
	
	// Top border with title
	fmt.Printf("\n%s╭─ %s%s%s ", ColorBrightCyan, ColorBold, title, ColorReset+ColorBrightCyan)
	for i := len(title) + 3; i < width-1; i++ {
		fmt.Print("─")
	}
	fmt.Printf("╮%s\n", ColorReset)
	
	// Balance line
	fmt.Printf("%s│ %s%s%s", ColorBrightCyan, ColorBrightGreen, balance, ColorReset)
	for i := len(balance) + 1; i < width-1; i++ {
		fmt.Print(" ")
	}
	fmt.Printf("%s│%s\n", ColorBrightCyan, ColorReset)
	
	// Endpoint line
	fmt.Printf("%s│ %s%s%s", ColorBrightCyan, ColorCyan, endpoint, ColorReset)
	for i := len(endpoint) + 1; i < width-1; i++ {
		fmt.Print(" ")
	}
	fmt.Printf("%s│%s\n", ColorBrightCyan, ColorReset)
	
	// Separator
	fmt.Printf("%s├", ColorBrightCyan)
	for i := 0; i < width-2; i++ {
		fmt.Print("─")
	}
	fmt.Printf("┤%s\n", ColorReset)
	
	// Menu options with better formatting
	fmt.Printf("%s│ %s%-*s%s %s│%s\n", ColorBrightCyan, ColorYellow, width-3, "1) Send Money", ColorReset, ColorBrightCyan, ColorReset)
	fmt.Printf("%s│ %s%-*s%s %s│%s\n", ColorBrightCyan, ColorBlue, width-3, "2) View Blockchain", ColorReset, ColorBrightCyan, ColorReset) 
	fmt.Printf("%s│ %s%-*s%s %s│%s\n", ColorBrightCyan, ColorMagenta, width-3, "3) View Peers (scan now)", ColorReset, ColorBrightCyan, ColorReset)
	fmt.Printf("%s│ %s%-*s%s %s│%s\n", ColorBrightCyan, ColorRed, width-3, "4) Exit", ColorReset, ColorBrightCyan, ColorReset)
	
	// Bottom border
	fmt.Printf("%s╰", ColorBrightCyan)
	for i := 0; i < width-2; i++ {
		fmt.Print("─")
	}
	fmt.Printf("╯%s\n", ColorReset)
}

func (w *Wallet) sendMoney(scanner *bufio.Scanner) {
	fmt.Println("[USER] Send Money selected")

	// Discover peers
	peers, err := w.discoverPeers()
	if err != nil {
		fmt.Printf("[ERROR] Discovery failed: %v\n", err)
		return
	}

	if len(peers) == 0 {
		fmt.Println("[DISCOVERY] No peers found")
		return
	}

	fmt.Printf("\n%s┌─ Select Recipient ─ %s%d%s peer(s) found ──────────────────┐%s\n", ColorYellow, ColorBrightGreen, len(peers), ColorReset+ColorYellow, ColorReset)
	fmt.Printf("%s│ %s%-3s %-12s %-6s %-20s%s │%s\n", ColorYellow, ColorBold, "#", "Name", "ID", "Address", ColorReset, ColorYellow)
	fmt.Printf("%s├─────────────────────────────────────────────────────────┤%s\n", ColorYellow, ColorReset)
	
	for i, peer := range peers {
		address := fmt.Sprintf("%s:%d", peer.IP, peer.Port)
		fmt.Printf("%s│ %s%-3d%s %s%-12s%s %s%-6s%s %s%-20s%s │%s\n",
			ColorYellow, ColorCyan, i+1, ColorReset,
			ColorWhite, peer.Name, ColorReset,
			ColorBlue, peer.Fingerprint, ColorReset,
			ColorGreen, address, ColorReset,
			ColorYellow)
	}
	
	fmt.Printf("%s└─────────────────────────────────────────────────────────┘%s\n", ColorYellow, ColorReset)

	// Select peer
	fmt.Printf("%sSelect peer (number): %s", ColorBrightCyan, ColorReset)
	if !scanner.Scan() {
		return
	}

	peerIndex, err := strconv.Atoi(strings.TrimSpace(scanner.Text()))
	if err != nil || peerIndex < 1 || peerIndex > len(peers) {
		fmt.Println("Invalid peer selection")
		return
	}

	selectedPeer := peers[peerIndex-1]

	// Enter amount
	fmt.Printf("%s[INPUT] Amount? %s", ColorBrightCyan, ColorReset)
	if !scanner.Scan() {
		return
	}

	amount, err := strconv.ParseUint(strings.TrimSpace(scanner.Text()), 10, 64)
	if err != nil || amount == 0 {
		fmt.Printf("%sInvalid amount%s\n", ColorRed, ColorReset)
		return
	}

	if amount > w.state.Balance {
		fmt.Printf("%sInsufficient balance (have %s%d%s, need %s%d%s)%s\n", ColorRed, ColorYellow, w.state.Balance, ColorRed, ColorYellow, amount, ColorRed, ColorReset)
		return
	}

	// Create and send block
	if err := w.createAndSendBlock(selectedPeer, amount); err != nil {
		fmt.Printf("[ERROR] Failed to send: %v\n", err)
		return
	}
}

func (w *Wallet) sendDiscoveryRequest(reqData []byte, udpPort int) {
	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
	if err != nil {
		return
	}
	defer conn.Close()

	conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := conn.Write(reqData)
	if err == nil && n > 0 {
		// Discovery packet sent successfully
	}
}

func (w *Wallet) discoverPeers() ([]Peer, error) {
	// Broadcast discovery request to multiple potential UDP ports
	req := DiscoveryRequest{
		Type:        "DISCOVER_REQUEST",
		Name:        w.name,
		Fingerprint: w.keys.Fingerprint,
		Port:        w.tcpPort,
	}

	reqData, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	responses := make(map[string]Peer)
	
	// Try discovery using common wallet names first, then broader scan
	commonNames := []string{"alice", "bob", "charlie", "dave", "eve", "frank", "grace", "henry"}
	
	// Temporarily close the main UDP listener to avoid conflicts
	w.udpConn.Close()
	
	// Small delay to ensure the port is fully released
	time.Sleep(100 * time.Millisecond)
	
	// Create a new UDP connection for discovery
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf(":%d", w.tcpPort+1000))
	if err != nil {
		return nil, err
	}
	
	discoveryConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	
	// Small delay to ensure the new listener is ready
	time.Sleep(100 * time.Millisecond)
	
	// NOW send the discovery requests
	for _, name := range commonNames {
		if name == w.name {
			continue
		}
		tcpPort := calculatePort(name)
		udpPort := tcpPort + 1000
		
		w.sendDiscoveryRequest(reqData, udpPort)
	}
	
	// Then do a broader scan with reasonable spacing
	for basePort := BASE_PORT; basePort < BASE_PORT+800; basePort += 10 {
		udpPort := basePort + 1000
		
		// Skip our own port and common names already tried
		if udpPort == w.tcpPort+1000 {
			continue
		}
		
		w.sendDiscoveryRequest(reqData, udpPort)
	}
	
	// Listen for responses on the discovery connection
	discoveryConn.SetReadDeadline(time.Now().Add(2 * time.Second))

	buffer := make([]byte, 1024)
	for {
		n, err := discoveryConn.Read(buffer)
		if err != nil {
			break // Timeout or error
		}

		var resp DiscoveryResponse
		if err := json.Unmarshal(buffer[:n], &resp); err != nil {
			continue
		}

		if resp.Type == "WALLET_INFO" && resp.Name != w.name {
			responses[resp.Name] = Peer{
				Name:        resp.Name,
				IP:          resp.IP,
				Port:        resp.Port,
				Fingerprint: resp.Fingerprint,
				PublicKey:   resp.PublicKey,
			}
		}
	}
	
	// Close discovery connection and restart main UDP listener
	discoveryConn.Close()
	w.startUDPListener()

	// Convert to sorted slice
	var peers []Peer
	for _, peer := range responses {
		peers = append(peers, peer)
	}

	sort.Slice(peers, func(i, j int) bool {
		return peers[i].Name < peers[j].Name
	})

	return peers, nil
}

func (w *Wallet) createAndSendBlock(peer Peer, amount uint64) error {
	// Generate nonce
	nonceBytes := make([]byte, 16)
	rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)

	// Get previous hash
	w.mu.RLock()
	prevHash, exists := w.state.LastSenderHash[w.keys.PublicKey]
	if !exists {
		prevHash = GENESIS_PREV_HASH
	}
	index := w.state.NextIndex
	w.mu.RUnlock()

	// Create block
	block := Block{
		Index:          index,
		SenderPubkey:   w.keys.PublicKey,
		ReceiverPubkey: peer.PublicKey,
		Amount:         amount,
		Timestamp:      time.Now().Unix(),
		Nonce:          nonce,
		PrevHash:       prevHash,
	}

	// Calculate txid
	block.TxID = w.calculateTxID(&block)

	// Sign block
	canonical := w.getCanonicalBlockData(&block)
	privKey := w.privkeyFromString(w.keys.PrivateKey)
	signature := ed25519.Sign(privKey, canonical)
	block.Signature = base64.StdEncoding.EncodeToString(signature)

	oldBalance := w.state.Balance
	
	// Send over TCP
	if err := w.sendBlockTCP(peer, &block); err != nil {
		return err
	}

	// Update local state only after successful send
	w.mu.Lock()
	w.state.Balance -= amount
	w.state.NextIndex++
	w.state.LastSenderHash[w.keys.PublicKey] = block.TxID
	newBalance := w.state.Balance
	w.mu.Unlock()

	w.ledger = append(w.ledger, block)
	w.saveLedger()
	w.saveState()

	fmt.Printf("\n╭─ Transaction Sent ─────────────────────────────────────╮\n")
	fmt.Printf("│ To: %s (%s)                                  │\n", peer.Name, peer.Fingerprint)
	fmt.Printf("│ Amount: -%d tokens                                    │\n", amount)
	fmt.Printf("│ Block: #%d                                            │\n", index)
	fmt.Printf("│ TxID: %s                                           │\n", block.TxID[:8])
	fmt.Printf("│ Status: Confirmed ✓                                  │\n")
	fmt.Printf("│ Balance: %d → %d                                     │\n", oldBalance, newBalance)
	fmt.Printf("╰───────────────────────────────────────────────────────╯\n")

	return nil
}

func (w *Wallet) sendBlockTCP(peer Peer, block *Block) error {
	address := net.JoinHostPort(peer.IP, strconv.Itoa(peer.Port))
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return fmt.Errorf("failed to connect: %v", err)
	}
	defer conn.Close()

	fmt.Printf("[NETWORK] Connected to %s — sending...\n", address)

	encoder := json.NewEncoder(conn)
	return encoder.Encode(block)
}

func (w *Wallet) viewBlockchain() {
	if len(w.ledger) == 0 {
		fmt.Printf("\n%s┌─ Blockchain ─────────────────────────────────────┐%s\n", ColorBlue, ColorReset)
		fmt.Printf("%s│                                                  │%s\n", ColorBlue, ColorReset)
		fmt.Printf("%s│  %sNo transactions yet%s                             │%s\n", ColorBlue, ColorDim, ColorReset, ColorBlue)
		fmt.Printf("%s│                                                  │%s\n", ColorBlue, ColorReset)
		fmt.Printf("%s└──────────────────────────────────────────────────┘%s\n", ColorBlue, ColorReset)
		return
	}

	fmt.Printf("\n%s┌─ Blockchain ─────────────────────────────────────────────────────┐%s\n", ColorBlue, ColorReset)
	fmt.Printf("%s│ %s%-3s %-12s %-6s %-8s %-10s%s │%s\n", ColorBlue, ColorBold, "#", "From→To", "Amount", "TxID", "Time", ColorReset, ColorBlue)
	fmt.Printf("%s├─────────────────────────────────────────────────────────────────┤%s\n", ColorBlue, ColorReset)

	for i, block := range w.ledger {
		senderName := w.getNameFromPubkey(block.SenderPubkey)
		receiverName := w.getNameFromPubkey(block.ReceiverPubkey)
		timestamp := time.Unix(block.Timestamp, 0).Format("15:04:05")
		
		// Format the transaction flow
		flow := fmt.Sprintf("%s→%s", senderName, receiverName)
		if len(flow) > 12 {
			flow = flow[:12]
		}
		
		fmt.Printf("%s│ %s%-3d%s %s%-12s%s %s%-6d%s %s%-8s%s %s%-10s%s │%s\n",
			ColorBlue, ColorCyan, i+1, ColorReset,
			ColorYellow, flow, ColorReset,
			ColorGreen, block.Amount, ColorReset,
			ColorMagenta, block.TxID[:4], ColorReset,
			ColorWhite, timestamp, ColorReset,
			ColorBlue)
	}
	
	fmt.Printf("%s└─────────────────────────────────────────────────────────────────┘%s\n", ColorBlue, ColorReset)
}

func (w *Wallet) viewPeers() {
	fmt.Println("[USER] View Peers selected")
	peers, err := w.discoverPeers()
	if err != nil {
		fmt.Printf("[ERROR] Discovery failed: %v\n", err)
		return
	}

	if len(peers) == 0 {
		fmt.Printf("\n%s┌─ Peer Discovery ─────────────────────────────────┐%s\n", ColorMagenta, ColorReset)
		fmt.Printf("%s│                                                  │%s\n", ColorMagenta, ColorReset)
		fmt.Printf("%s│  %sNo peers found on the network%s                   │%s\n", ColorMagenta, ColorDim, ColorReset, ColorMagenta)
		fmt.Printf("%s│                                                  │%s\n", ColorMagenta, ColorReset)
		fmt.Printf("%s└──────────────────────────────────────────────────┘%s\n", ColorMagenta, ColorReset)
		return
	}

	fmt.Printf("\n%s┌─ Peer Discovery ─ Found %s%d%s peer(s) ────────────────────┐%s\n", ColorMagenta, ColorBrightGreen, len(peers), ColorReset+ColorMagenta, ColorReset)
	fmt.Printf("%s│ %s%-3s %-12s %-6s %-20s%s │%s\n", ColorMagenta, ColorBold, "#", "Name", "ID", "Address", ColorReset, ColorMagenta)
	fmt.Printf("%s├─────────────────────────────────────────────────────────┤%s\n", ColorMagenta, ColorReset)
	
	for i, peer := range peers {
		address := fmt.Sprintf("%s:%d", peer.IP, peer.Port)
		fmt.Printf("%s│ %s%-3d%s %s%-12s%s %s%-6s%s %s%-20s%s │%s\n",
			ColorMagenta, ColorCyan, i+1, ColorReset,
			ColorYellow, peer.Name, ColorReset,
			ColorBlue, peer.Fingerprint, ColorReset,
			ColorGreen, address, ColorReset,
			ColorMagenta)
	}
	
	fmt.Printf("%s└─────────────────────────────────────────────────────────┘%s\n", ColorMagenta, ColorReset)
}

func (w *Wallet) getNameFromPubkey(pubkey string) string {
	if pubkey == w.keys.PublicKey {
		return w.name
	}

	// Generate fingerprint for unknown pubkeys
	pk := w.pubkeyFromString(pubkey)
	if pk == nil {
		return "Unknown"
	}

	fingerprint := generateFingerprint(pk)
	return fmt.Sprintf("(%s)", fingerprint)
}

func (w *Wallet) calculateTxID(block *Block) string {
	canonical := w.getCanonicalBlockData(block)
	hash := sha256.Sum256(canonical)
	return hex.EncodeToString(hash[:])
}

func (w *Wallet) getCanonicalBlockData(block *Block) []byte {
	// Create canonical representation for hashing/signing
	canonical := fmt.Sprintf("%d%s%s%d%d%s%s",
		block.Index,
		block.SenderPubkey,
		block.ReceiverPubkey,
		block.Amount,
		block.Timestamp,
		block.Nonce,
		block.PrevHash)

	return []byte(canonical)
}

func (w *Wallet) pubkeyFromString(s string) ed25519.PublicKey {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return ed25519.PublicKey(key)
}

func (w *Wallet) privkeyFromString(s string) ed25519.PrivateKey {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return ed25519.PrivateKey(key)
}

func (w *Wallet) cleanup() {
	if w.tcpListener != nil {
		w.tcpListener.Close()
	}
	if w.udpConn != nil {
		w.udpConn.Close()
	}
}
