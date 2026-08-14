The problem: Evaluating and securing AI agents is a significant challenge in the agentic-AI community. Developers struggle to effectively scan agents for dangerous capabilities, ensure runtime integrity, and provide tamper-evident records of agent actions. This lack of tooling poses risks for safety, compliance, and responsible AI deployment.

Why this project shape/stack: This prototype provides a Go service that acts as an "Agent Security Proxy." Go was chosen for its excellent concurrency model, strong typing, and ease of building high-performance network services, which are ideal for an inline proxy. The proxy intercepts agent requests/responses, applies configurable security policies, and generates an auditable log. This "proxy" pattern allows for non-invasive integration into existing agent architectures, acting as a gatekeeper and observer without requiring modifications to the agents themselves. The service includes a simple policy engine and a tamper-evident logging mechanism.

Setup and usage instructions (zero API keys):

1.  **Prerequisites:** Go (1.18 or higher)
2.  **Clone the repository:**
    ```bash
    git clone <repository-url>
    cd agent-security-proxy
    ```
3.  **Run the proxy:**
    ```bash
    go run main.go
    ```
    The proxy will start on `http://localhost:8080`.

4.  **Simulate an agent interaction (using `curl`):**

    *   **Safe Request:**
        ```bash
        curl -X POST -H "Content-Type: application/json" -d '{"agent_id": "agent-alpha", "action": "search", "payload": {"query": "latest news"}}' http://localhost:8080/agent/action
        ```
        Expected Output:
        ```json
        {"status":"ok","agent_id":"agent-alpha","action":"search","response":"Simulated agent response for action: search with payload: map[query:latest news]"}
        ```

    *   **Blocked Request (due to "dangerous" keyword):**
        ```bash
        curl -X POST -H "Content-Type: application/json" -d '{"agent_id": "agent-beta", "action": "execute_code", "payload": {"code": "rm -rf /"}}' http://localhost:8080/agent/action
        ```
        Expected Output:
        ```json
        {"error":"Policy violation: Action 'execute_code' is blocked. Detected dangerous keyword in payload: 'rm -rf /'","status":"blocked"}
        ```

    *   **Blocked Request (due to action type):**
        ```bash
        curl -X POST -H "Content-Type: application/json" -d '{"agent_id": "agent-gamma", "action": "system_access", "payload": {"target": "/etc/passwd"}}' http://localhost:8080/agent/action
        ```
        Expected Output:
        ```json
        {"error":"Policy violation: Action 'system_access' is blocked.","status":"blocked"}
        ```

    *   **Check Audit Log (optional, requires a separate utility or direct file inspection):**
        The proxy writes audit logs to `audit.log`. You can inspect this file to see the tamper-evident records. Each entry includes a hash of the previous entry, forming a rudimentary blockchain-like audit trail.

No optional real-LLM adapter exists for this prototype, as the core problem is agent security and integrity, not LLM content generation or analysis. The proxy operates at the layer of agent actions and payloads, which can originate from or be destined for an LLM, but the proxy itself doesn't directly interact with LLM APIs.
