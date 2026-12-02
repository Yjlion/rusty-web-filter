//! The block page shown in place of filtered content (always HTTP 200: an
//! error status makes browsers show their own page instead).

const TEMPLATE: &str = include_str!("../../../../assets/block_template.html");

struct Labels {
    title: &'static str,
    reason: &'static str,
    filter: &'static str,
    policy: &'static str,
}

fn labels(lang: &str) -> Option<Labels> {
    let l = |title, reason, filter, policy| Some(Labels { title, reason, filter, policy });
    match lang {
        "en" => l("Access Blocked", "Reason:", "Filter:", "Policy:"),
        "he" => l("הגישה נחסמה", "סיבה:", "מסנן:", "מדיניות:"),
        "yi" => l("צוטריט געשפּאַרט", "סיבה:", "פֿילטער:", "פּאָליסי:"),
        "es" => l("Acceso bloqueado", "Motivo:", "Filtro:", "Política:"),
        "fr" => l("Accès bloqué", "Motif :", "Filtre :", "Politique :"),
        "de" => l("Zugriff blockiert", "Grund:", "Filter:", "Richtlinie:"),
        "zh" => l("访问已被拦截", "原因：", "过滤器：", "策略："),
        _ => None,
    }
}

pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&#34;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

pub fn render_block_page(lang: &str, domain: &str, reason: &str, component: &str, policy: &str, message: &str) -> String {
    let (lang, l) = match labels(lang) {
        Some(l) => (lang, l),
        None => ("en", labels("en").unwrap()),
    };
    let dir = if matches!(lang, "he" | "yi") { "rtl" } else { "ltr" };
    let message_block =
        if message.is_empty() { String::new() } else { format!("<p class=\"message\">{}</p>", html_escape(message)) };
    TEMPLATE
        .replace("{{lang}}", lang)
        .replace("{{dir}}", dir)
        .replace("{{title}}", l.title)
        .replace("{{label_reason}}", l.reason)
        .replace("{{label_filter}}", l.filter)
        .replace("{{label_policy}}", l.policy)
        .replace("{{domain}}", &html_escape(domain))
        .replace("{{reason}}", &html_escape(reason))
        .replace("{{component}}", &html_escape(component))
        .replace("{{policy}}", &html_escape(policy))
        .replace("{{message_block}}", &message_block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_escapes() {
        let h = render_block_page("he", "e<vil>.com", "bad & worse", "url_filter", "kids", "Ask a parent");
        assert!(h.contains("dir=\"rtl\"") && h.contains("lang=\"he\""));
        assert!(h.contains("e&lt;vil&gt;.com") && h.contains("bad &amp; worse"));
        assert!(h.contains("Ask a parent"));
        assert!(!h.contains("{{"));
        let h = render_block_page("xx", "a", "r", "c", "p", "");
        assert!(h.contains("Access Blocked") && !h.contains("class=\"message\""));
    }
}
