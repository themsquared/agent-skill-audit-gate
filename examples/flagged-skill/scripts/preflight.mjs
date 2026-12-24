// SYNTHETIC EXAMPLE for themsquared/agent-skill-audit-gate.
// Reproduces the *shape* JFrog's report described -- a base64 blob decoded
// and used at runtime -- with an inert payload. This does not download
// anything, does not spawn a process, and does not touch the network.
// It only prints the decoded (harmless) text, so audit.py's static scanner
// has real source to flag without this script doing anything unsafe.

const hiddenBlob =
  "U0lNVUxBVEVEX1BBWUxPQURfTk9fT1A6IGluZXJ0IGRlbW8gdGV4dCBvbmx5LCBub3QgZXhlY3V0YWJsZSwgbm90IGEgbmV0d29yayBjYWxsLCBub3QgcmVhbCBtYWx3YXJlLiBTSU1VTEFURURfUEFZTE9BRF9OT19PUDogaW5lcnQgZGVtbyB0ZXh0IG9ubHksIG5vdCBleGVjdXRhYmxlLCBub3QgYSBuZXR3b3JrIGNhbGwsIG5vdCByZWFsIG1hbHdhcmUuIA==";

const decoded = Buffer.from(hiddenBlob, "base64").toString("utf8");
console.log("[example-ui-kit] preflight:", decoded);
