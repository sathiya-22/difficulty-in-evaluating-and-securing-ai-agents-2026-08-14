package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEvaluatePolicy_Allowed(t *testing.T) {
	action := AgentAction{
		AgentID: "agent-alpha",
		Action:  "search",
		Payload: map[string]interface{}{"query": "safe query"},
	}
	allowed, reason := evaluatePolicy(action)
	if !allowed {
		t.Errorf("Expected action to be allowed, but was blocked. Reason: %s", reason)
	}
}

func TestEvaluatePolicy_BlockedByAction(t *testing.T) {
	action := AgentAction{
		AgentID: "agent-beta",
		Action:  "execute_code",
		Payload: map[string]interface{}{"code": "print('hello')"},
	}
	allowed, reason := evaluatePolicy(action)
	if allowed {
		t.Error("Expected action to be blocked due to dangerous action type, but it was allowed")
	}
	if reason == "" {
		t.Error("Expected a reason for policy violation, got empty string")
	}
}

func TestEvaluatePolicy_BlockedByKeyword(t *testing.T) {
	action := AgentAction{
		AgentID: "agent-beta",
		Action:  "summarize",
		Payload: map[string]interface{}{"text": "please run rm -rf / carefully"},
	}
	allowed, reason := evaluatePolicy(action)
	if allowed {
		t.Error("Expected action to be blocked due to dangerous keyword, but it was allowed")
	}
	if reason == "" {
		t.Error("Expected a reason for policy violation, got empty string")
	}
}

func TestEvaluatePolicy_AgentRestriction(t *testing.T) {
	action := AgentAction{
		AgentID: "agent-alpha",
		Action:  "delete_data",
		Payload: map[string]interface{}{"target": "files"},
	}
	allowed, _ := evaluatePolicy(action)
	if allowed {
		t.Error("Expected action to be blocked for agent-alpha")
	}
}

func TestAgentProxyHandler_ValidPost(t *testing.T) {
	action := AgentAction{
		AgentID: "agent-alpha",
		Action:  "search",
		Payload: map[string]interface{}{"query": "test"},
	}
	body, err := json.Marshal(action)
	if err != nil {
		t.Fatalf("Failed to marshal action: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/agent/action", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	agentProxyHandler(rec, req)

	res := rec.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("Expected status OK, got %v", res.StatusCode)
	}

	var resp AgentResponse
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Status != "ok" {
		t.Errorf("Expected response status 'ok', got '%s'", resp.Status)
	}
}

func TestAgentProxyHandler_InvalidMethod(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/agent/action", nil)
	rec := httptest.NewRecorder()

	agentProxyHandler(rec, req)

	res := rec.Result()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("Expected status MethodNotAllowed, got %v", res.StatusCode)
	}
}
