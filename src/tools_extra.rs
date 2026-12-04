// First-party tool builders (NOT ports of the upstream scythe_server.py):
// common offensive-security CLIs the original did not cover. Same shape as the
// other builders — params in, shell command out — and they reuse the
// push_additional helper defined in tools_manual.rs (same module after
// include!). Values are interpolated raw, like every other builder: the API is
// the trust boundary (loopback-only, unauthenticated by design), not these.

fn register_extra(m: &mut HashMap<&'static str, Builder>) {
    m.insert("whois", t_whois);
    m.insert("whatweb", t_whatweb);
    m.insert("sslscan", t_sslscan);
    m.insert("testssl", t_testssl);
    m.insert("theharvester", t_theharvester);
    m.insert("naabu", t_naabu);
    m.insert("dnsx", t_dnsx);
    m.insert("dnsrecon", t_dnsrecon);
    m.insert("medusa", t_medusa);
    m.insert("hashid", t_hashid);
    m.insert("cewl", t_cewl);
}

fn t_whois(p: &Params) -> Result<String, String> {
    let domain = p.get("domain", "");
    if domain.is_empty() {
        return Err("domain parameter is required".into());
    }
    let mut command = "whois".to_string();
    push_additional(&mut command, p);
    command.push_str(&format!(" {domain}"));
    Ok(command)
}

fn t_whatweb(p: &Params) -> Result<String, String> {
    let url = p.get("url", "");
    // Aggression 1 (stealthy) by default; 3 = plugin-level probing.
    let aggression = p.get("aggression", "1");
    if url.is_empty() {
        return Err("url parameter is required".into());
    }
    let mut command = format!("whatweb -a {aggression}");
    push_additional(&mut command, p);
    command.push_str(&format!(" {url}"));
    Ok(command)
}

fn t_sslscan(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    if target.is_empty() {
        return Err("target parameter is required".into());
    }
    let mut command = "sslscan".to_string();
    if p.flag("no_failed", true) {
        command.push_str(" --no-failed");
    }
    push_additional(&mut command, p);
    command.push_str(&format!(" {target}"));
    Ok(command)
}

fn t_testssl(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    if target.is_empty() {
        return Err("target parameter is required".into());
    }
    let mut command = "testssl.sh".to_string();
    push_additional(&mut command, p);
    command.push_str(&format!(" {target}"));
    Ok(command)
}

fn t_theharvester(p: &Params) -> Result<String, String> {
    let domain = p.get("domain", "");
    let sources = p.get("sources", "all");
    let limit = p.get("limit", "");
    if domain.is_empty() {
        return Err("domain parameter is required".into());
    }
    let mut command = format!("theHarvester -d {domain} -b {sources}");
    if !limit.is_empty() {
        command.push_str(&format!(" -l {limit}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_naabu(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let ports = p.get("ports", "");
    let rate = p.get("rate", "");
    if target.is_empty() {
        return Err("target parameter is required".into());
    }
    let mut command = format!("naabu -host {target}");
    if !ports.is_empty() {
        command.push_str(&format!(" -p {ports}"));
    }
    if !rate.is_empty() {
        command.push_str(&format!(" -rate {rate}"));
    }
    if p.flag("silent", false) {
        command.push_str(" -silent");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_dnsx(p: &Params) -> Result<String, String> {
    let domain = p.get("domain", "");
    let list = p.get("list", "");
    let wordlist = p.get("wordlist", "");
    if domain.is_empty() && list.is_empty() {
        return Err("domain or list parameter is required".into());
    }
    let mut command = "dnsx".to_string();
    if !domain.is_empty() {
        command.push_str(&format!(" -d {domain}"));
    }
    if !list.is_empty() {
        command.push_str(&format!(" -l {list}"));
    }
    if !wordlist.is_empty() {
        command.push_str(&format!(" -w {wordlist}"));
    }
    if p.flag("silent", false) {
        command.push_str(" -silent");
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_dnsrecon(p: &Params) -> Result<String, String> {
    let domain = p.get("domain", "");
    let scan_type = p.get("scan_type", "std");
    if domain.is_empty() {
        return Err("domain parameter is required".into());
    }
    let mut command = format!("dnsrecon -d {domain} -t {scan_type}");
    push_additional(&mut command, p);
    Ok(command)
}

fn t_medusa(p: &Params) -> Result<String, String> {
    let target = p.get("target", "");
    let module = p.get("module", "");
    let username = p.get("username", "");
    let username_file = p.get("username_file", "");
    let password = p.get("password", "");
    let password_file = p.get("password_file", "");
    if target.is_empty() || module.is_empty() {
        return Err("target and module parameters are required".into());
    }
    if (username.is_empty() && username_file.is_empty())
        || (password.is_empty() && password_file.is_empty())
    {
        return Err("username/username_file and password/password_file are required".into());
    }
    let mut command = format!("medusa -h {target} -M {module}");
    if !username.is_empty() {
        command.push_str(&format!(" -u {username}"));
    } else {
        command.push_str(&format!(" -U {username_file}"));
    }
    if !password.is_empty() {
        command.push_str(&format!(" -p {password}"));
    } else {
        command.push_str(&format!(" -P {password_file}"));
    }
    push_additional(&mut command, p);
    Ok(command)
}

fn t_hashid(p: &Params) -> Result<String, String> {
    let hash_value = p.get("hash", "");
    if hash_value.is_empty() {
        return Err("hash parameter is required".into());
    }
    let mut command = "hashid".to_string();
    if p.flag("mode", false) {
        // -m: also show the hashcat/john mode for each match.
        command.push_str(" -m");
    }
    push_additional(&mut command, p);
    command.push_str(&format!(" '{hash_value}'"));
    Ok(command)
}

fn t_cewl(p: &Params) -> Result<String, String> {
    let url = p.get("url", "");
    let depth = p.get("depth", "2");
    let min_length = p.get("min_length", "");
    if url.is_empty() {
        return Err("url parameter is required".into());
    }
    let mut command = format!("cewl -d {depth}");
    if !min_length.is_empty() {
        command.push_str(&format!(" -m {min_length}"));
    }
    push_additional(&mut command, p);
    command.push_str(&format!(" {url}"));
    Ok(command)
}
