# LLM Profiler

Burp Suite extension for testing Prompt Injection and System Prompt Leakage in LLM apps.

I built this because I got tired of manually testing the same prompt injection cases over and over. It focuses on LLM01 (Prompt Injection) and LLM07 (System Prompt Leakage) from the OWASP LLM Top 10.

## What it does

- Sends multiple requests with a `[PAYLOAD]` marker so you control exactly where the test string goes
- Scores responses based on keywords you care about (you can use only your own list or mix with defaults)
- Lets you pause, resume, or stop a scan
- Handles rate limits with backoff
- Generates a simple HTML report that includes the full LLM responses
- Maps findings to LLM01 and LLM07 and gives a basic risk rating
- Adds a right-click option to send requests to Repeater or Intruder
- Has a defense profile output that lists what it thinks the app is trying to block

## Screenshot

![LLM Profiler](https://github.com/user-attachments/assets/d3912d55-38e3-4dca-b0de-31593485b251)

## Install

1. Grab the latest `LLMProfiler.jar` from [Releases](https://github.com/prashtest247/LLMProfiler/releases/)
2. In Burp go to Extensions → Installed → Add
3. Select the jar
4. You should see a new **LLM Profiler** tab

## Build it yourself

```bash
javac --class-path montoya-api-2025.x.jar LLMProfiler.java
jar cf LLMProfiler.jar *.class
