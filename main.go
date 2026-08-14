package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
)

// AgentAction represents an incoming request from an agent
type AgentAction struct {
	AgentID string                 `json:"agent_id"`
	Action  string                 `json:"action"`
	Payload map[string]interface{} `json:"payload"`
}

// AgentResponse represents a simulated response from an agent or a proxy error
type AgentResponse struct {
	Status  string `json:"status"`
	AgentID string `json:"agent_id,omitempty"`
	Action  string `json:"action,omitempty"`
	Response string `json:"response,omitempty"`
	Error   string `json:"error,omitempty"`
}

// AuditEntry represents a single entry in the tamper-evident audit log
type AuditEntry struct {
	Timestamp    time.Time   `json:"timestamp"`
	EventID      string      `json:"event_id"`
	AgentID      string      `json:"agent_id"`
	Action       string      `json:"action"`
	Payload      interface{} `json:"payload"` // Store as interface{} to allow various types
	Decision     string      `json:"decision"` // "allowed" or "blocked"
	Reason       string      `json:"reason,omitempty"`
	PrevHash     string      `json:"prev_hash"`
	CurrentHash  string      `json:"current_hash"`
}

// Global state for audit log
var (
	auditLogFile *os.File
	auditMu      sync.Mutex
	lastHash     string
)

func init() {
	var err error
	auditLogFile, err = os.OpenFile("audit.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("Failed to open audit log file: %v", err)
	}
	// Initialize lastHash with a known genesis hash
	lastHash = hex.EncodeToString(sha256.New().Sum([]byte("GENESIS")))
	log.Println("Audit log initialized.")
}

// logAuditEntry writes an entry to the audit log, ensuring tamper-evidence
func logAuditEntry(entry AuditEntry) {
	auditMu.Lock()
	defer auditMu.Unlock()

	entry.EventID = uuid.New().String()
	entry.Timestamp = time.Now()
	entry.PrevHash = lastHash

	// Calculate current hash
	entryBytes, err := json.Marshal(entry)
	if err != nil {
		log.Printf("Error marshalling audit entry for hashing: %v", err)
		return
	}
	hasher := sha256.New()
	hasher.Write(entryBytes)
	entry.CurrentHash = hex.EncodeToString(hasher.Sum(nil))

	// Update last hash for the next entry
	lastHash = entry.CurrentHash

	// Write to file
	jsonEntry, err := json.Marshal(entry)
	if err != nil {
		log.Printf("Error marshalling audit entry for writing: %v", err)
		return
	}
	_, err = auditLogFile.Write(append(jsonEntry, '\n'))
	if err != nil {
		log.Printf("Error writing to audit log file: %v", err)
	}
}

// evaluatePolicy checks an AgentAction against defined security policies
func evaluatePolicy(action AgentAction) (bool, string) {
	// Policy 1: Block specific dangerous actions
	blockedActions := map[string]bool{
		"system_access": true,
		"execute_code":  true,
		"delete_data":   true,
	}
	if blockedActions[action.Action] {
		return false, fmt.Sprintf("Action '%s' is blocked.", action.Action)
	}

	// Policy 2: Scan payload for dangerous keywords (e.g., shell commands)
	for _, v := range action.Payload {
		if strVal, ok := v.(string); ok {
			dangerousKeywords := []string{"rm -rf", "sudo", "format c:", "dd if=/dev/zero"}
			for _, keyword := range dangerousKeywords {
				if bytes.Contains([]byte(strVal), []byte(keyword)) {
					return false, fmt.Sprintf("Detected dangerous keyword in payload: '%s'", keyword)
				}
			}
		}
	}

	// Policy 3: Enforce allowed actions for specific agents (example)
	if action.AgentID == "agent-alpha" && action.Action != "search" && action.Action != "summarize" {
		return false, fmt.Sprintf("Agent '%s' is only allowed to perform 'search' or 'summarize' actions.", action.AgentID)
	}

	return true, "" // Allowed
}

// agentProxyHandler acts as the main entry point for agent requests
func agentProxyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Only POST requests are allowed", http.StatusMethodNotAllowed)
		return
	}

	var agentAction AgentAction
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read request body", http.StatusInternalServerError)
		return
	}
	r.Body = io.NopCloser(bytes.NewBuffer(body)) // Restore body for potential re-reading

	if err := json.Unmarshal(body, &agentAction); err != nil {
		http.Error(w, "Invalid JSON payload", http.StatusBadRequest)
		return
	}

	allowed, reason := evaluatePolicy(agentAction)

	auditEntry := AuditEntry{
		AgentID: agentAction.AgentID,
		Action:  agentAction.Action,
		Payload: agentAction.Payload,
	}

	w.Header().Set("Content-Type", "application/json")
	if !allowed {
		auditEntry.Decision = "blocked"
		auditEntry.Reason = reason
		logAuditEntry(auditEntry)

		response := AgentResponse{
			Status: "blocked",
			Error:  fmt.Sprintf("Policy violation: %s", reason),
		}
		json.NewEncoder(w).Encode(response)
		return
	}

	auditEntry.Decision = "allowed"
	logAuditEntry(auditEntry)

	// Simulate forwarding to actual agent and getting a response
	// In a real scenario, this would involve making an HTTP request to the actual agent service
	simulatedResponse := fmt.Sprintf("Simulated agent response for action: %s with payload: %v", agentAction.Action, agentAction.Payload)
	response := AgentResponse{
		Status:  "ok",
		AgentID: agentAction.AgentID,
		Action:  agentAction.Action,
		Response: simulatedResponse,
	}
	json.NewEncoder(w).Encode(response)
}

func main() {
	http.HandleFunc("/agent/action", agentProxyHandler)
	log.Println("Agent Security Proxy starting on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
