# LLM Profiler

**Professional Burp Suite Extension for LLM Security Testing**

LLM Profiler is a purpose-built Burp Suite extension designed for deep testing of **Prompt Injection (LLM01)** and **System Prompt Leakage (LLM07)** vulnerabilities in LLM-powered applications.

---

## Key Features

- Multi-request support with strict `[PAYLOAD]` marker validation
- Dynamic scoring engine with custom sensitive keywords
- Option to use only custom keywords or prioritize default keywords
- Pause / Resume / Stop controls during scanning
- Case-insensitive keyword replacement in payloads
- Professional HTML reporting with full LLM responses
- OWASP LLM Top 10 mapping (LLM01 & LLM07)
- Risk rating (Critical / High / Medium / Low)
- Defense Profile generation
- Right-click context menu integration (Send to Repeater / Intruder)
- Rate-limit handling with exponential backoff
- Clean and organized UI

---

## Screenshots

> Add your screenshots here later

---

## Installation

1. Download the latest `LLMProfiler.jar` from the [Releases](https://github.com/yourusername/LLMProfiler/releases) section  
   **or** compile it yourself (see below).

2. Open Burp Suite → **Extensions** → **Installed** → **Add**

3. Select the `LLMProfiler.jar` file

4. The extension will appear as a new tab: **LLM Profiler**

---

## How to Compile

```bash
# Make sure you have the Montoya API jar
javac --class-path montoya-api-2025.x.jar LLMProfiler.java
jar cf LLMProfiler.jar *.class