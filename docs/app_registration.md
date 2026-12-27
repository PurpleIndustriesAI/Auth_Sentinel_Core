# Local application registration protocol v1

An application that asks for authorization can publish a local application declaration on first normal user launch and when their version changes. The declaration identifies the application and the type of authorization it may request; it is not evidence that the application is currently running or that an observed prompt came from it.

Windows location: the current user's LocalAppData folder, then AuthSentinel/registrations/<app_id>.json. For other platforms use the AuthSentinel data directory defined by store.data_dir(). Write only the application's own file, atomically, as the normal user. Do not install AuthSentinel, enable its monitoring, change its settings, or elevate just to register. A missing or older monitor does not prevent the application from functioning; expose the registration status accurately.

Example:

```json
{"schema_version":1,"app_id":"DiskCheckTool","app_version":"0.4.0","display_name":"Disk Check Tool","publisher":"Example Publisher","authorization":"uac","trust":"unverified_self_report"}
```

The reader accepts exactly these seven fields. App identifiers use letters, digits and underscores, starting with a letter, up to 64 characters. Version and display labels are bounded and restricted to printable ASCII. Authorization is one of uac, webauthn, credential, multiple, or none. File names must exactly match their declared identifier. The reader considers at most 128 directory entries and reads at most 4097 bytes per candidate. It rejects oversized, malformed and mismatched records. The GUI Registered apps action and Crew/MCP status expose the declarations. The record is self reported, not a signature, installed application inventory, live process identity, or proof of approval. Do not use it to grant permissions, bypass UAC, correlate a prompt as proven, or execute any code. No credentials, paths, serials, host identifiers, or remote upload are needed.

A future authenticated prompt attribution mechanism must use verified operating system evidence and a separate security review. Registration does not replace the real Windows authorization dialog.

## Verification

The isolated registration reader fixture passed on Linux using synthetic data. It rejected mismatched filenames, oversized and malformed records and false trust claims. GUI, Crew/MCP integration and actual Windows registration remain to be exercised with a real installed monitor. No binary was published in this change.
