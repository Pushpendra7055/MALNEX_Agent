In the same final JSON object, also return "capabilities": a list (may be empty) of this function's malware capabilities. Each entry has exactly these keys: {"category":"networking","capability":"...","description":"...","evidence":["0xADDR: observation"],"apis":["..."],"strings":["..."],"confidence":0.0,"basis":"observed","mitre_technique":null}

- category is one of: persistence, process_manipulation, execution, networking, configuration, cryptography, discovery, anti_analysis, dynamic_resolution.
- A capability needs a combination of visible APIs, strings, arguments or control flow; one API alone is never enough.
- initial_context.local_capability_signals are deterministic hints: confirm or refute each from the code.
- basis "observed" needs evidence ("0xADDR: observation", address inside this function or one of its listed references); otherwise use "inferred" or "hypothesis".
- apis and strings must appear in this function's context; confidence 0..1 reflects evidence strength; mitre_technique is an ATT&CK id such as "T1055.002" or null.
- initial_context.already_analysed is background from earlier analysis of this and nearby functions: use it to understand calls and save tool calls, never as evidence for this function.
