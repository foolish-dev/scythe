// Hand-ported tool builders: endpoints whose command-building used compound
// validations, numeric guards, list-join assembly or Python-side file work that
// the transpiler does not emit. Faithful ports of the upstream bodies.
//
// A few upstream `/api/tools/*` endpoints are not external CLI tools at all but
// internal browser/HTTP-framework orchestrators (browser-agent,
// burpsuite-alternative, and the non-`request` actions of http-framework).
// Those engines are out of scope for this rewrite, so the builders return a
// clear error rather than fabricate a command.

#[allow(unused_variables)]
fn register_manual(m: &mut HashMap<&'static str, Builder>) {
    m.insert("angr", t_angr);
    m.insert("api_fuzzer", t_api_fuzzer);
    m.insert("arjun", t_arjun);
    m.insert("arp-scan", t_arp_scan);
    m.insert("browser-agent", t_browser_agent);
    m.insert("burpsuite-alternative", t_burpsuite_alternative);
    m.insert("checkov", t_checkov);
    m.insert("cloudmapper", t_cloudmapper);
    m.insert("dalfox", t_dalfox);
    m.insert("docker-bench-security", t_docker_bench_security);
    m.insert("enum4linux-ng", t_enum4linux_ng);
    m.insert("exiftool", t_exiftool);
    m.insert("falco", t_falco);
    m.insert("foremost", t_foremost);
    m.insert("gdb", t_gdb);
    m.insert("gdb-peda", t_gdb_peda);
    m.insert("ghidra", t_ghidra);
    m.insert("gobuster", t_gobuster);
    m.insert("graphql_scanner", t_graphql_scanner);
    m.insert("hakrawler", t_hakrawler);
    m.insert("hashcat", t_hashcat);
    m.insert("hashpump", t_hashpump);
    m.insert("http-framework", t_http_framework);
    m.insert("hydra", t_hydra);
    m.insert("jwt_analyzer", t_jwt_analyzer);
    m.insert("kube-bench", t_kube_bench);
    m.insert("libc-database", t_libc_database);
    m.insert("metasploit", t_metasploit);
    m.insert("nmap-advanced", t_nmap_advanced);
    m.insert("one-gadget", t_one_gadget);
    m.insert("pacu", t_pacu);
    m.insert("prowler", t_prowler);
    m.insert("pwninit", t_pwninit);
    m.insert("pwntools", t_pwntools);
    m.insert("radare2", t_radare2);
    m.insert("responder", t_responder);
    m.insert("ropper", t_ropper);
    m.insert("rpcclient", t_rpcclient);
    m.insert("scout-suite", t_scout_suite);
    m.insert("steghide", t_steghide);
    m.insert("terrascan", t_terrascan);
    m.insert("trivy", t_trivy);
    m.insert("zap", t_zap);
}

// Append " additional_args" when the parameter is non-empty.
fn push_additional(command: &mut String, p: &Params) {
    let a = p.get("additional_args", "");
    if !a.is_empty() {
        command.push_str(&format!(" {a}"));
    }
}

// Write a temp file, returning a 500-style error string on failure.
fn write_temp(path: &str, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("Server error: {e}"))
}

fn int_param(p: &Params, key: &str, default: i64) -> i64 {
    p.get(key, &default.to_string()).parse::<i64>().unwrap_or(default)
}

fn t_angr(p: &Params) -> Result<String, String> {
    let binary = p.get("binary", "");
    let script_content = p.get("script_content", "");
    let find_address = p.get("find_address", "");
    let avoid_addresses = p.get("avoid_addresses", "");
    let analysis_type = p.get("analysis_type", "symbolic");
    if binary.is_empty() {
        return Err("Binary parameter is required".into());
    }
    let script_file = "/tmp/angr_analysis.py";
    if !script_content.is_empty() {
        write_temp(script_file, &script_content)?;
    } else {
        let mut template = format!(
            "#!/usr/bin/env python3\nimport angr\nimport sys\nproject = angr.Project('{binary}', auto_load_libs=False)\nprint(\"Loaded binary: {binary}\")\nprint(f\"Architecture: {{project.arch}}\")\nprint(f\"Entry point: {{hex(project.entry)}}\")\n"
        );
        if analysis_type == "symbolic" {
            let find = if find_address.is_empty() { "None".into() } else { find_address.clone() };
            let avoid = if avoid_addresses.is_empty() {
                "[]".to_string()
            } else {
                format!("[{}]", avoid_addresses.split(',').map(|s| format!("'{}'", s.trim())).collect::<Vec<_>>().join(", "))
            };
            template.push_str(&format!(
                "state = project.factory.entry_state()\nsimgr = project.factory.simulation_manager(state)\nfind_addr = {find}\navoid_addrs = {avoid}\nif find_addr:\n    simgr.explore(find=find_addr, avoid=avoid_addrs)\n    if simgr.found:\n        print(\"Found solution!\")\n        print(simgr.found[0].posix.dumps(0))\n    else:\n        print(\"No solution found\")\nelse:\n    print(\"No find address specified\")\n"
            ));
        } else if analysis_type == "cfg" {
            template.push_str("cfg = project.analyses.CFGFast()\nprint(f\"CFG nodes: {len(cfg.graph.nodes())}\")\nprint(f\"CFG edges: {len(cfg.graph.edges())}\")\n");
        }
        write_temp(script_file, &template)?;
    }
    let mut command = format!("python3 {script_file}");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_api_fuzzer(p: &Params) -> Result<String, String> {
    let base_url = p.get("base_url", "");
    if base_url.is_empty() {
        return Err("Base URL parameter is required".into());
    }
    let base = base_url.trim_end_matches('/').to_string();
    let wordlist = p.get("wordlist", "/usr/share/wordlists/api/api-endpoints.txt");
    let endpoints: Vec<String> = p
        .0
        .get("endpoints")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let methods: Vec<String> = p
        .0
        .get("methods")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec!["GET".into(), "POST".into(), "PUT".into(), "DELETE".into()]);
    if endpoints.is_empty() {
        // No explicit endpoints: fuzz candidate paths from the wordlist.
        let method_list = methods.join(" ");
        return Ok(format!(
            "while IFS= read -r ep; do for m in {method_list}; do \
curl -s -o /dev/null -w \"$m {base}/$ep %{{http_code}} %{{size_download}}\\n\" \
-X \"$m\" \"{base}/$ep\"; done; done < {wordlist}"
        ));
    }
    // One shell command that curls each endpoint/method, as the upstream loop did.
    let mut parts = Vec::new();
    for ep in &endpoints {
        let test_url = format!("{}/{}", base, ep.trim_start_matches('/'));
        for m in &methods {
            parts.push(format!(
                "curl -s -o /dev/null -w '{} {} %{{http_code}} %{{size_download}}\\n' -X {} '{}'",
                m, test_url, m, test_url
            ));
        }
    }
    Ok(parts.join("; "))
}

fn t_arjun(p: &Params) -> Result<String, String> {
    let url = p.get("url", "");
    let method = p.get("method", "GET");
    let data = p.get("data", "");
    let headers = p.get("headers", "");
    let timeout = p.get("timeout", "");
    let output_file = p.get("output_file", "");
    // Parameter-discovery (arjun_parameter_discovery) inputs; both twins share
    // this endpoint, so it reads the union of their parameters.
    let wordlist = p.get("wordlist", "");
    let delay = p.get("delay", "");
    let threads = p.get("threads", "");
    if url.is_empty() {
        return Err("URL parameter is required".into());
    }
    let mut command = format!("arjun -u {url} -m {method}");
    if !data.is_empty() {
        command.push_str(&format!(" -d '{data}'"));
    }
    if !headers.is_empty() {
        command.push_str(&format!(" --headers '{headers}'"));
    }
    if !timeout.is_empty() {
        command.push_str(&format!(" --timeout {timeout}"));
    }
    if !output_file.is_empty() {
        command.push_str(&format!(" -oJ {output_file}"));
    }
    if !wordlist.is_empty() {
        command.push_str(&format!(" -w {wordlist}"));
    }
    if !threads.is_empty() {
        command.push_str(&format!(" -t {threads}"));
    }
    if !delay.is_empty() {
        command.push_str(&format!(" -d {delay}"));
    }
    if p.flag("stable", false) {
        command.push_str(" --stable");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_arp_scan(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let interface = p.get("interface", "");
    let local_network = p.flag("local_network", false);
    let timeout = p.get("timeout", "500");
    let retry = p.get("retry", "3");
    if target.is_empty() && !local_network {
        return Err("Target parameter or local_network flag is required".into());
    }
    let mut command = format!("arp-scan -t {timeout} -r {retry}");
    if !interface.is_empty() {
        command.push_str(&format!(" -I {interface}"));
    }
    if local_network {
        command.push_str(" -l");
    } else {
        command.push_str(&format!(" {target}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_browser_agent(p: &Params) -> Result<String, String> {
    // The Selenium browser engine is out of scope for this rewrite. The
    // parameters are still accepted (and advertised over MCP for parity with
    // upstream's browser_agent_inspect) but the tool returns a clear error
    // rather than a fabricated command.
    let url = p.get("url", "");
    let _ = (
        p.flag("headless", true),
        int_param(p, "wait_time", 5),
        p.get("action", "navigate"),
        int_param(p, "proxy_port", 0),
        p.flag("active_tests", false),
    );
    if url.is_empty() {
        return Err("url parameter is required".into());
    }
    Err("browser-agent uses the internal Selenium browser engine, which is out of scope for this rewrite".into())
}

fn t_burpsuite_alternative(p: &Params) -> Result<String, String> {
    // The internal scan engine is out of scope for this rewrite. The parameters
    // are still accepted (and advertised over MCP for parity with upstream's
    // burpsuite_alternative_scan) but the tool returns a clear error rather than
    // a fabricated command.
    let target = p.get("target", "");
    let _ = (
        p.get("scan_type", "comprehensive"),
        p.flag("headless", true),
        int_param(p, "max_depth", 3),
        int_param(p, "max_pages", 50),
    );
    if target.is_empty() {
        return Err("target parameter is required".into());
    }
    Err("burpsuite-alternative uses the internal browser/HTTP-framework engine, which is out of scope for this rewrite".into())
}

fn t_checkov(p: &Params) -> Result<String, String> {
    let directory = p.get("directory", ".");
    let framework = p.get("framework", "");
    let check = p.get("check", "");
    let skip_check = p.get("skip_check", "");
    let output_format = p.get("output_format", "json");
    let mut command = format!("checkov -d {directory}");
    if !framework.is_empty() {
        command.push_str(&format!(" --framework {framework}"));
    }
    if !check.is_empty() {
        command.push_str(&format!(" --check {check}"));
    }
    if !skip_check.is_empty() {
        command.push_str(&format!(" --skip-check {skip_check}"));
    }
    if !output_format.is_empty() {
        command.push_str(&format!(" --output {output_format}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_cloudmapper(p: &Params) -> Result<String, String> {
    let action = p.get("action", "collect");
    let account = p.get("account", "");
    let config = p.get("config", "config.json");
    let mut command = format!("cloudmapper {action}");
    if !account.is_empty() {
        command.push_str(&format!(" --account {account}"));
    }
    if !config.is_empty() {
        command.push_str(&format!(" --config {config}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_dalfox(p: &Params) -> Result<String, String> {
    let url = p.get("url", "");
    let pipe_mode = p.flag("pipe_mode", false);
    let custom_payload = p.get("custom_payload", "");
    if url.is_empty() && !pipe_mode {
        return Err("URL parameter is required".into());
    }
    let mut command = if pipe_mode {
        "dalfox pipe".to_string()
    } else {
        format!("dalfox url {url}")
    };
    if p.flag("blind", false) {
        command.push_str(" --blind");
    }
    if p.flag("mining_dom", true) {
        command.push_str(" --mining-dom");
    }
    if p.flag("mining_dict", true) {
        command.push_str(" --mining-dict");
    }
    if !custom_payload.is_empty() {
        command.push_str(&format!(" --custom-payload '{custom_payload}'"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_docker_bench_security(p: &Params) -> Result<String, String> {
    let checks = p.get("checks", "");
    let exclude = p.get("exclude", "");
    let output_file = p.get("output_file", "/tmp/docker-bench-results.json");
    let mut command = "docker-bench-security".to_string();
    if !checks.is_empty() {
        command.push_str(&format!(" -c {checks}"));
    }
    if !exclude.is_empty() {
        command.push_str(&format!(" -e {exclude}"));
    }
    if !output_file.is_empty() {
        command.push_str(&format!(" -l {output_file}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_enum4linux_ng(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let username = p.get("username", "");
    let password = p.get("password", "");
    let domain = p.get("domain", "");
    if target.is_empty() {
        return Err("Target parameter is required".into());
    }
    let mut command = format!("enum4linux-ng {target}");
    if !username.is_empty() {
        command.push_str(&format!(" -u {username}"));
    }
    if !password.is_empty() {
        command.push_str(&format!(" -p {password}"));
    }
    if !domain.is_empty() {
        command.push_str(&format!(" -d {domain}"));
    }
    let mut opts = String::new();
    if p.flag("shares", true) {
        opts.push('S');
    }
    if p.flag("users", true) {
        opts.push('U');
    }
    if p.flag("groups", true) {
        opts.push('G');
    }
    if p.flag("policy", true) {
        opts.push('P');
    }
    if !opts.is_empty() {
        let joined = opts.chars().map(|c| c.to_string()).collect::<Vec<_>>().join(",");
        command.push_str(&format!(" -A {joined}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_exiftool(p: &Params) -> Result<String, String> {
    let file_path = p.get("file_path", "");
    let output_format = p.get("output_format", "");
    let tags = p.get("tags", "");
    if file_path.is_empty() {
        return Err("File path parameter is required".into());
    }
    let mut command = "exiftool".to_string();
    if !output_format.is_empty() {
        command.push_str(&format!(" -{output_format}"));
    }
    if !tags.is_empty() {
        command.push_str(&format!(" -{tags}"));
    }
    push_additional(&mut command, p);
    command.push_str(&format!(" {file_path}"));
    Ok(command)
}

fn t_falco(p: &Params) -> Result<String, String> {
    let config_file = p.get("config_file", "/etc/falco/falco.yaml");
    let rules_file = p.get("rules_file", "");
    let output_format = p.get("output_format", "json");
    let duration = p.get("duration", "60");
    let mut command = format!("timeout {duration} falco");
    if !config_file.is_empty() {
        command.push_str(&format!(" --config {config_file}"));
    }
    if !rules_file.is_empty() {
        command.push_str(&format!(" --rules {rules_file}"));
    }
    if output_format == "json" {
        command.push_str(" --json");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_foremost(p: &Params) -> Result<String, String> {
    let input_file = p.get("input_file", "");
    let output_dir = p.get("output_dir", "/tmp/foremost_output");
    let file_types = p.get("file_types", "");
    if input_file.is_empty() {
        return Err("Input file parameter is required".into());
    }
    std::fs::create_dir_all(&output_dir).map_err(|e| format!("Server error: {e}"))?;
    let mut command = format!("foremost -o {output_dir}");
    if !file_types.is_empty() {
        command.push_str(&format!(" -t {file_types}"));
    }
    push_additional(&mut command, p);
    command.push_str(&format!(" {input_file}"));
    Ok(command)
}

fn t_gdb(p: &Params) -> Result<String, String> {
    let binary = p.get("binary", "");
    let commands = p.get("commands", "");
    let script_file = p.get("script_file", "");
    if binary.is_empty() {
        return Err("Binary parameter is required".into());
    }
    let mut command = format!("gdb {binary}");
    if !script_file.is_empty() {
        command.push_str(&format!(" -x {script_file}"));
    }
    if !commands.is_empty() {
        let temp_script = "/tmp/gdb_commands.txt";
        write_temp(temp_script, &commands)?;
        command.push_str(&format!(" -x {temp_script}"));
    }
    push_additional(&mut command, p);
    command.push_str(" -batch");
    Ok(command)
}

fn t_gdb_peda(p: &Params) -> Result<String, String> {
    let binary = p.get("binary", "");
    let commands = p.get("commands", "");
    let attach_pid = int_param(p, "attach_pid", 0);
    let core_file = p.get("core_file", "");
    if binary.is_empty() && attach_pid == 0 && core_file.is_empty() {
        return Err("Binary, PID, or core file parameter is required".into());
    }
    let mut command = "gdb -q".to_string();
    if !binary.is_empty() {
        command.push_str(&format!(" {binary}"));
    }
    if !core_file.is_empty() {
        command.push_str(&format!(" {core_file}"));
    }
    if attach_pid != 0 {
        command.push_str(&format!(" -p {attach_pid}"));
    }
    if !commands.is_empty() {
        let temp_script = "/tmp/gdb_peda_commands.txt";
        write_temp(temp_script, &format!("source ~/peda/peda.py\n{commands}\nquit\n"))?;
        command.push_str(&format!(" -x {temp_script}"));
    } else {
        command.push_str(" -ex 'source ~/peda/peda.py' -ex 'quit'");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_ghidra(p: &Params) -> Result<String, String> {
    let binary = p.get("binary", "");
    let project_name = p.get("project_name", "scythe_analysis");
    let script_file = p.get("script_file", "");
    let analysis_timeout = int_param(p, "analysis_timeout", 300);
    let output_format = p.get("output_format", "xml");
    if binary.is_empty() {
        return Err("Binary parameter is required".into());
    }
    let project_dir = format!("/tmp/ghidra_projects/{project_name}");
    std::fs::create_dir_all(&project_dir).map_err(|e| format!("Server error: {e}"))?;
    let mut command = format!(
        "analyzeHeadless {project_dir} {project_name} -import {binary} -deleteProject"
    );
    if analysis_timeout > 0 {
        command.push_str(&format!(" -analysisTimeoutPerFile {analysis_timeout}"));
    }
    if !script_file.is_empty() {
        command.push_str(&format!(" -postScript {script_file}"));
    }
    if output_format == "xml" {
        command.push_str(&format!(" -postScript ExportXml.java {project_dir}/analysis.xml"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_gobuster(p: &Params) -> Result<String, String> {
    let url = p.get("url", "");
    let mode = p.get("mode", "dir");
    let wordlist = p.get("wordlist", "/usr/share/wordlists/dirb/common.txt");
    if url.is_empty() {
        return Err("URL parameter is required".into());
    }
    if !["dir", "dns", "fuzz", "vhost"].contains(&mode.as_str()) {
        return Err(format!("Invalid mode: {mode}. Must be one of: dir, dns, fuzz, vhost"));
    }
    let mut command = format!("gobuster {mode} -u {url} -w {wordlist}");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_graphql_scanner(p: &Params) -> Result<String, String> {
    let endpoint = p.get("endpoint", "");
    let introspection = p.flag("introspection", true);
    // query_depth and test_mutations are accepted for parity with the upstream
    // MCP tool; the curl-based probe does not vary by them.
    let _query_depth = int_param(p, "query_depth", 10);
    let _test_mutations = p.flag("test_mutations", true);
    if endpoint.is_empty() {
        return Err("GraphQL endpoint parameter is required".into());
    }
    let query = if introspection {
        // The introspection query the upstream scanner sends.
        "{ __schema { types { name fields { name type { name } } } } }"
    } else {
        "{ __typename }"
    };
    Ok(format!(
        "curl -s -X POST -H 'Content-Type: application/json' -d '{{\"query\":\"{query}\"}}' '{endpoint}'"
    ))
}

fn t_hakrawler(p: &Params) -> Result<String, String> {
    let url = p.get("url", "");
    let depth = p.get("depth", "2");
    if url.is_empty() {
        return Err("URL parameter is required".into());
    }
    let mut command = format!("echo '{url}' | hakrawler -d {depth}");
    if p.flag("forms", true) {
        command.push_str(" -s");
    }
    if p.flag("robots", true) || p.flag("sitemap", true) || p.flag("wayback", false) {
        command.push_str(" -subs");
    }
    command.push_str(" -u");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_hashcat(p: &Params) -> Result<String, String> {
    let hash_file = p.get("hash_file", "");
    let hash_type = p.get("hash_type", "");
    let attack_mode = p.get("attack_mode", "0");
    let wordlist = p.get("wordlist", "/usr/share/wordlists/rockyou.txt");
    let mask = p.get("mask", "");
    if hash_file.is_empty() {
        return Err("Hash file parameter is required".into());
    }
    if hash_type.is_empty() {
        return Err("Hash type parameter is required".into());
    }
    let mut command = format!("hashcat -m {hash_type} -a {attack_mode} {hash_file}");
    if attack_mode == "0" && !wordlist.is_empty() {
        command.push_str(&format!(" {wordlist}"));
    } else if attack_mode == "3" && !mask.is_empty() {
        command.push_str(&format!(" {mask}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_hashpump(p: &Params) -> Result<String, String> {
    let signature = p.get("signature", "");
    let data = p.get("data", "");
    let key_length = p.get("key_length", "");
    let append_data = p.get("append_data", "");
    if signature.is_empty() || data.is_empty() || key_length.is_empty() || append_data.is_empty() {
        return Err("Signature, data, key_length, and append_data parameters are required".into());
    }
    let mut command = format!("hashpump -s {signature} -d '{data}' -k {key_length} -a '{append_data}'");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_http_framework(p: &Params) -> Result<String, String> {
    let action = p.get("action", "request");
    if action != "request" {
        return Err(format!(
            "http-framework action '{action}' uses the internal HTTP engine, which is out of scope; only 'request' is supported (as curl)"
        ));
    }
    let url = p.get("url", "");
    let method = p.get("method", "GET");
    if url.is_empty() {
        return Err("url parameter is required".into());
    }
    let mut command = format!("curl -s -X {method}");
    if let Some(headers) = p.0.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers {
            if let Some(val) = v.as_str() {
                command.push_str(&format!(" -H '{k}: {val}'"));
            }
        }
    }
    if let Some(cookies) = p.0.get("cookies").and_then(|v| v.as_object()) {
        let jar: Vec<String> = cookies
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|val| format!("{k}={val}")))
            .collect();
        if !jar.is_empty() {
            command.push_str(&format!(" -b '{}'", jar.join("; ")));
        }
    }
    if let Some(data) = p.0.get("data") {
        if let Some(s) = data.as_str() {
            if !s.is_empty() {
                command.push_str(&format!(" -d '{s}'"));
            }
        } else if data.is_object() && !data.as_object().unwrap().is_empty() {
            command.push_str(&format!(" -d '{}'", data));
        }
    }
    command.push_str(&format!(" '{url}'"));
    Ok(command)
}

fn t_hydra(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let service = p.get("service", "");
    let username = p.get("username", "");
    let username_file = p.get("username_file", "");
    let password = p.get("password", "");
    let password_file = p.get("password_file", "");
    if target.is_empty() || service.is_empty() {
        return Err("Target and service parameters are required".into());
    }
    if (username.is_empty() && username_file.is_empty())
        || (password.is_empty() && password_file.is_empty())
    {
        return Err("Username/username_file and password/password_file are required".into());
    }
    let mut command = "hydra -t 4".to_string();
    if !username.is_empty() {
        command.push_str(&format!(" -l {username}"));
    } else if !username_file.is_empty() {
        command.push_str(&format!(" -L {username_file}"));
    }
    if !password.is_empty() {
        command.push_str(&format!(" -p {password}"));
    } else if !password_file.is_empty() {
        command.push_str(&format!(" -P {password_file}"));
    }
    push_additional(&mut command, p);
    command.push_str(&format!(" {target} {service}"));
    Ok(command)
}

fn t_jwt_analyzer(p: &Params) -> Result<String, String> {
    let jwt_token = p.get("jwt_token", "");
    let target_url = p.get("target_url", "");
    if jwt_token.is_empty() {
        return Err("JWT token parameter is required".into());
    }
    if target_url.is_empty() {
        return Err(
            "jwt_analyzer's offline token decode is out of scope; provide target_url for the active 'alg:none' check (sent via curl)".into(),
        );
    }
    // base64url of {"alg":"none","typ":"JWT"}, '=' stripped.
    let none_header = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";
    let payload = jwt_token.split('.').nth(1).unwrap_or("");
    let none_token = format!("{none_header}.{payload}.");
    Ok(format!(
        "curl -s -H 'Authorization: Bearer {none_token}' '{target_url}'"
    ))
}

fn t_kube_bench(p: &Params) -> Result<String, String> {
    let targets = p.get("targets", "");
    let version = p.get("version", "");
    let config_dir = p.get("config_dir", "");
    let output_format = p.get("output_format", "json");
    let mut command = "kube-bench".to_string();
    if !targets.is_empty() {
        command.push_str(&format!(" --targets {targets}"));
    }
    if !version.is_empty() {
        command.push_str(&format!(" --version {version}"));
    }
    if !config_dir.is_empty() {
        command.push_str(&format!(" --config-dir {config_dir}"));
    }
    if !output_format.is_empty() {
        command.push_str(&format!(" --outputfile /tmp/kube-bench-results.{output_format} --json"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_libc_database(p: &Params) -> Result<String, String> {
    let action = p.get("action", "find");
    let symbols = p.get("symbols", "");
    let libc_id = p.get("libc_id", "");
    if (action == "dump" || action == "download") && libc_id.is_empty() {
        return Err("libc_id parameter is required for dump/download actions".into());
    }
    let base = "cd /opt/libc-database 2>/dev/null || cd ~/libc-database 2>/dev/null || echo 'libc-database not found'";
    let mut command = match action.as_str() {
        "find" => format!("{base} && ./find {symbols}"),
        "dump" => format!("{base} && ./dump {libc_id}"),
        "download" => format!("{base} && ./download {libc_id}"),
        other => return Err(format!("Invalid action: {other}")),
    };
    push_additional(&mut command, p);
    Ok(command)
}

fn t_metasploit(p: &Params) -> Result<String, String> {
    let module = p.get("module", "");
    if module.is_empty() {
        return Err("Module parameter is required".into());
    }
    let mut resource = format!("use {module}\n");
    if let Some(options) = p.0.get("options").and_then(|v| v.as_object()) {
        for (k, v) in options {
            let val = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            resource.push_str(&format!("set {k} {val}\n"));
        }
    }
    resource.push_str("exploit\n");
    let resource_file = "/tmp/scythe_msf_resource.rc";
    write_temp(resource_file, &resource)?;
    Ok(format!("msfconsole -q -r {resource_file}"))
}

fn t_nmap_advanced(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let scan_type = p.get("scan_type", "-sS");
    let ports = p.get("ports", "");
    let timing = p.get("timing", "T4");
    let nse_scripts = p.get("nse_scripts", "");
    if target.is_empty() {
        return Err("Target parameter is required".into());
    }
    let mut command = format!("nmap {scan_type} {target}");
    if !ports.is_empty() {
        command.push_str(&format!(" -p {ports}"));
    }
    if p.flag("stealth", false) {
        command.push_str(" -T2 -f --mtu 24");
    } else {
        command.push_str(&format!(" -{timing}"));
    }
    if p.flag("os_detection", false) {
        command.push_str(" -O");
    }
    if p.flag("version_detection", false) {
        command.push_str(" -sV");
    }
    let aggressive = p.flag("aggressive", false);
    if aggressive {
        command.push_str(" -A");
    }
    if !nse_scripts.is_empty() {
        command.push_str(&format!(" --script={nse_scripts}"));
    } else if !aggressive {
        command.push_str(" --script=default,discovery,safe");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_one_gadget(p: &Params) -> Result<String, String> {
    let libc_path = p.get("libc_path", "");
    let level = p.get("level", "1");
    if libc_path.is_empty() {
        return Err("libc_path parameter is required".into());
    }
    let mut command = format!("one_gadget {libc_path} --level {level}");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_pacu(p: &Params) -> Result<String, String> {
    let session_name = p.get("session_name", "scythe_session");
    let modules = p.get("modules", "");
    let data_services = p.get("data_services", "");
    let regions = p.get("regions", "");
    let mut cmds = vec![format!("set_session {session_name}")];
    if !data_services.is_empty() {
        cmds.push(format!("data {data_services}"));
    }
    if !regions.is_empty() {
        cmds.push(format!("set_regions {regions}"));
    }
    if !modules.is_empty() {
        for m in modules.split(',') {
            cmds.push(format!("run {}", m.trim()));
        }
    }
    cmds.push("exit".into());
    let command_file = "/tmp/pacu_commands.txt";
    write_temp(command_file, &cmds.join("\n"))?;
    let mut command = format!("pacu < {command_file}");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_prowler(p: &Params) -> Result<String, String> {
    let provider = p.get("provider", "aws");
    let profile = p.get("profile", "default");
    let region = p.get("region", "");
    let checks = p.get("checks", "");
    let output_dir = p.get("output_dir", "/tmp/prowler_output");
    let output_format = p.get("output_format", "json");
    std::fs::create_dir_all(&output_dir).map_err(|e| format!("Server error: {e}"))?;
    let mut command = format!("prowler {provider}");
    if !profile.is_empty() {
        command.push_str(&format!(" --profile {profile}"));
    }
    if !region.is_empty() {
        command.push_str(&format!(" --region {region}"));
    }
    if !checks.is_empty() {
        command.push_str(&format!(" --checks {checks}"));
    }
    command.push_str(&format!(" --output-directory {output_dir}"));
    command.push_str(&format!(" --output-format {output_format}"));
    push_additional(&mut command, p);
    Ok(command)
}

fn t_pwninit(p: &Params) -> Result<String, String> {
    let binary = p.get("binary", "");
    let libc = p.get("libc", "");
    let ld = p.get("ld", "");
    let template_type = p.get("template_type", "python");
    if binary.is_empty() {
        return Err("Binary parameter is required".into());
    }
    let mut command = format!("pwninit --bin {binary}");
    if !libc.is_empty() {
        command.push_str(&format!(" --libc {libc}"));
    }
    if !ld.is_empty() {
        command.push_str(&format!(" --ld {ld}"));
    }
    if !template_type.is_empty() {
        command.push_str(&format!(" --template {template_type}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_pwntools(p: &Params) -> Result<String, String> {
    let script_content = p.get("script_content", "");
    let target_binary = p.get("target_binary", "");
    let target_host = p.get("target_host", "");
    let target_port = int_param(p, "target_port", 0);
    let exploit_type = p.get("exploit_type", "local");
    if script_content.is_empty() && target_binary.is_empty() {
        return Err("Script content or target binary is required".into());
    }
    let script_file = "/tmp/pwntools_exploit.py";
    if !script_content.is_empty() {
        write_temp(script_file, &script_content)?;
    } else {
        let mut template = format!(
            "#!/usr/bin/env python3\nfrom pwn import *\n# exploit_type: {exploit_type}\ncontext.arch = 'amd64'\ncontext.os = 'linux'\ncontext.log_level = 'info'\n",
        );
        if !target_binary.is_empty() {
            template.push_str(&format!("p = process('{target_binary}')\n"));
        } else if !target_host.is_empty() && target_port != 0 {
            template.push_str(&format!("p = remote('{target_host}', {target_port})\n"));
        }
        template.push_str("p.interactive()\n");
        write_temp(script_file, &template)?;
    }
    let mut command = format!("python3 {script_file}");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_radare2(p: &Params) -> Result<String, String> {
    let binary = p.get("binary", "");
    let commands = p.get("commands", "");
    if binary.is_empty() {
        return Err("Binary parameter is required".into());
    }
    let mut command = if !commands.is_empty() {
        let temp_script = "/tmp/r2_commands.txt";
        write_temp(temp_script, &commands)?;
        format!("r2 -i {temp_script} -q {binary}")
    } else {
        format!("r2 -q {binary}")
    };
    push_additional(&mut command, p);
    Ok(command)
}

fn t_responder(p: &Params) -> Result<String, String> {
    let interface = p.get("interface", "eth0");
    let duration = p.get("duration", "300");
    let mut command = format!("timeout {duration} responder -I {interface}");
    if p.flag("analyze", false) {
        command.push_str(" -A");
    }
    if p.flag("wpad", true) {
        command.push_str(" -w");
    }
    if p.flag("force_wpad_auth", false) {
        command.push_str(" -F");
    }
    if p.flag("fingerprint", false) {
        command.push_str(" -f");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_ropper(p: &Params) -> Result<String, String> {
    let binary = p.get("binary", "");
    let gadget_type = p.get("gadget_type", "rop");
    let arch = p.get("arch", "");
    let search_string = p.get("search_string", "");
    if binary.is_empty() {
        return Err("Binary parameter is required".into());
    }
    let mut command = format!("ropper --file {binary}");
    match gadget_type.as_str() {
        "rop" => command.push_str(" --rop"),
        "jop" => command.push_str(" --jop"),
        "sys" => command.push_str(" --sys"),
        "all" => command.push_str(" --all"),
        _ => {}
    }
    if int_param(p, "quality", 1) > 1 {
        command.push_str(&format!(" --quality {}", p.get("quality", "1")));
    }
    if !arch.is_empty() {
        command.push_str(&format!(" --arch {arch}"));
    }
    if !search_string.is_empty() {
        command.push_str(&format!(" --search '{search_string}'"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_rpcclient(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let username = p.get("username", "");
    let password = p.get("password", "");
    let domain = p.get("domain", "");
    let commands = p.get("commands", "enumdomusers;enumdomgroups;querydominfo");
    if target.is_empty() {
        return Err("Target parameter is required".into());
    }
    let mut auth = if !username.is_empty() && !password.is_empty() {
        format!("-U {username}%{password}")
    } else if !username.is_empty() {
        format!("-U {username}")
    } else {
        "-U ''".to_string()
    };
    if !domain.is_empty() {
        auth.push_str(&format!(" -W {domain}"));
    }
    let seq = commands.replace(';', "\n");
    let mut command = format!("echo -e '{seq}' | rpcclient {auth} {target}");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_scout_suite(p: &Params) -> Result<String, String> {
    let provider = p.get("provider", "aws");
    let profile = p.get("profile", "default");
    let report_dir = p.get("report_dir", "/tmp/scout-suite");
    let services = p.get("services", "");
    let exceptions = p.get("exceptions", "");
    std::fs::create_dir_all(&report_dir).map_err(|e| format!("Server error: {e}"))?;
    let mut command = format!("scout {provider}");
    if !profile.is_empty() && provider == "aws" {
        command.push_str(&format!(" --profile {profile}"));
    }
    if !services.is_empty() {
        command.push_str(&format!(" --services {services}"));
    }
    if !exceptions.is_empty() {
        command.push_str(&format!(" --exceptions {exceptions}"));
    }
    command.push_str(&format!(" --report-dir {report_dir}"));
    push_additional(&mut command, p);
    Ok(command)
}

fn t_steghide(p: &Params) -> Result<String, String> {
    let action = p.get("action", "");
    let cover_file = p.get("cover_file", "");
    let embed_file = p.get("embed_file", "");
    let passphrase = p.get("passphrase", "");
    let output_file = p.get("output_file", "");
    if action.is_empty() {
        return Err("Action parameter is required".into());
    }
    if cover_file.is_empty() {
        return Err("Cover file parameter is required".into());
    }
    let mut command = match action.as_str() {
        "extract" => {
            let mut c = format!("steghide extract -sf {cover_file}");
            if !output_file.is_empty() {
                c.push_str(&format!(" -xf {output_file}"));
            }
            c
        }
        "embed" => {
            if embed_file.is_empty() {
                return Err("Embed file required for embed action".into());
            }
            format!("steghide embed -cf {cover_file} -ef {embed_file}")
        }
        "info" => format!("steghide info {cover_file}"),
        _ => return Err("Invalid action. Use: extract, embed, info".into()),
    };
    if !passphrase.is_empty() {
        command.push_str(&format!(" -p {passphrase}"));
    } else {
        command.push_str(" -p ''");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_terrascan(p: &Params) -> Result<String, String> {
    let scan_type = p.get("scan_type", "all");
    let iac_dir = p.get("iac_dir", ".");
    let policy_type = p.get("policy_type", "");
    let output_format = p.get("output_format", "json");
    let severity = p.get("severity", "");
    let mut command = format!("terrascan scan -t {scan_type} -d {iac_dir}");
    if !policy_type.is_empty() {
        command.push_str(&format!(" -p {policy_type}"));
    }
    if !output_format.is_empty() {
        command.push_str(&format!(" -o {output_format}"));
    }
    if !severity.is_empty() {
        command.push_str(&format!(" --severity {severity}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_trivy(p: &Params) -> Result<String, String> {
    let scan_type = p.get("scan_type", "image");
    let target = p.get("target", "");
    let output_format = p.get("output_format", "json");
    let severity = p.get("severity", "");
    let output_file = p.get("output_file", "");
    let mut command = format!("trivy {scan_type} {target}");
    if !output_format.is_empty() {
        command.push_str(&format!(" --format {output_format}"));
    }
    if !severity.is_empty() {
        command.push_str(&format!(" --severity {severity}"));
    }
    if !output_file.is_empty() {
        command.push_str(&format!(" --output {output_file}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_zap(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let scan_type = p.get("scan_type", "baseline");
    let api_key = p.get("api_key", "");
    let daemon = p.flag("daemon", false);
    let port = p.get("port", "8090");
    let host = p.get("host", "127.0.0.1");
    let format_type = p.get("format_type", "xml");
    let output_file = p.get("output_file", "");
    if target.is_empty() && scan_type != "daemon" {
        return Err("a target must be given for a scan (omit only in daemon mode)".into());
    }
    let mut command = if daemon {
        let mut c = format!("zaproxy -daemon -host {host} -port {port}");
        if !api_key.is_empty() {
            c.push_str(&format!(" -config api.key={api_key}"));
        }
        c
    } else {
        let mut c = format!("zaproxy -cmd -quickurl {target}");
        if !format_type.is_empty() {
            c.push_str(&format!(" -quickout {format_type}"));
        }
        if !output_file.is_empty() {
            c.push_str(&format!(" -quickprogress -dir \"{output_file}\""));
        }
        if !api_key.is_empty() {
            c.push_str(&format!(" -config api.key={api_key}"));
        }
        c
    };
    push_additional(&mut command, p);
    Ok(command)
}
