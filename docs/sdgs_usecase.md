# SDG Use Case: Resilient Realtime Communication

ARQP-v2 can be framed as a social-problem-solving communication prototype for unreliable networks where some messages matter more than others.

## Disaster Network Communication

During disasters, local wireless or temporary networks can experience heavy packet loss. ARQP-v2 prioritizes important realtime packets and can recover protected updates without forcing every packet into full reliable delivery.

Example traffic:

- rescue team position updates
- urgent route changes
- short command/control messages
- lower-priority telemetry that can be dropped if stale

## School and Public Network Safety Alerts

Unstable public or school networks can lose packets during congestion. ARQP-v2 models how safety alerts or protected state can receive selective recovery while fresh low-value updates remain lightweight.

## Emergency IoT Sensor Data

Emergency IoT systems often send mixed traffic:

- critical threshold alarms
- protected sensor readings
- frequent fresh telemetry
- disposable heartbeat updates

Priority-aware recovery can reduce final loss for important messages while keeping overhead measurable.

## SDG Alignment

- SDG 9: Industry, Innovation and Infrastructure
  - ARQP-v2 explores resilient digital infrastructure for unreliable networks.
- SDG 11: Sustainable Cities and Communities
  - The protocol targets emergency communication, public safety alerts, and city sensor networks.
- SDG 3: Good Health and Well-being
  - Timely emergency signals and sensor alerts can support safety and response workflows.

## Prototype Scope

ARQP-v2 is not a deployed disaster communication system. It is a research prototype that demonstrates how realtime networking can balance reliability, deadline usefulness, and overhead.
