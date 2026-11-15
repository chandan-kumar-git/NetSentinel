# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary: evaluators, professors and recruiters who open NetSentinel as a project demo or portfolio piece (confirmed by the owner). They click around for a few minutes, usually on a laptop, and need the product to explain itself and feel like a real security tool.

Secondary: the owner, presenting it live and running it locally against the FastAPI backend.

## Product Purpose

NetSentinel is an AI-based network intrusion detection system. It inspects packets (Packet Guard: header, payload, tail checks), groups them into flows, scores each flow with a trained model, raises alerts grouped by attacker, and keeps an audit trail. Success for the demo: a visitor understands the pipeline and sees it react to traffic and simulated attacks within the first minute.

## Positioning

Every verdict is explainable: each flow shows why it was scored that way (model probability against the threshold, signature rules, most unusual features), and every event is tagged with where it came from (live capture, PCAP, CSV, synthetic simulation, API).

## Operating Context

- Local mode: FastAPI backend (`app.py`), trained scikit-learn models, SQLite store, optional Scapy live capture.
- Hosted demo mode (Vercel, static): no backend. The browser generates realistic, randomized traffic and responses so every visit differs (owner's decision).
- Workflows: watch the dashboard, start a capture, simulate an attack, inspect a rejected packet, upload a PCAP or CSV, open a flow's prediction, review alerts and incidents, change model settings, export reports.

## Capabilities and Constraints

- Pages: Dashboard, Live Capture, Packet Guard, Upload PCAP, Predictions, Alerts, Settings, Network Topology, Five-Layer Defense, Attack Simulator, ML Model Laboratory, Threat Intelligence, Incident Investigation, Upload CSV, Reports & Audit.
- Plain HTML, CSS and JavaScript served by FastAPI; no framework, no build step for local mode.
- Markup IDs and the backend API contract are load-bearing for the JavaScript and the tests.
- NetSentinel observes passively: "rejected" means excluded from analysis, never removed from the network. Responses are simulated unless an enforcer is registered.

## Brand Commitments

- Name: NetSentinel.
- Voice: plain, exact, honest about limits (synthetic data is labelled; scores are not calibrated probabilities).

## Evidence on Hand

- Real trained synthetic-profile model and its held-out metrics (`models/`).
- No customers, benchmarks on real networks, or testimonials; none may be invented.

## Product Principles

1. Show the pipeline working, not a claim that it works.
2. Every number can be traced to a flow, a packet or a rule.
3. Simulated is always labelled simulated.
4. A first-time visitor should know where to click next.
