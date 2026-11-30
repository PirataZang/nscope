//! Da versão do kernel (o que o `-O` enxerga) às distros que usavam esse kernel, e a distro
//! revelada pelos banners dos serviços (`-sV`), que costuma ser mais precisa.
//! Kernel = o padrão de cada versão no lançamento; atualizações (HWE, backports) podem trazer outro.

use super::xml::Port;
use std::cmp::Ordering;

/// (distro, versão, kernel padrão no lançamento). Versões de servidor mais usadas.
static RELEASES: &[(&str, &str, &str)] = &[
    ("Ubuntu LTS", "6.06", "2.6.15"),
    ("Ubuntu LTS", "8.04", "2.6.24"),
    ("Ubuntu LTS", "10.04", "2.6.32"),
    ("Ubuntu LTS", "12.04", "3.2"),
    ("Ubuntu LTS", "14.04", "3.13"),
    ("Ubuntu LTS", "16.04", "4.4"),
    ("Ubuntu LTS", "18.04", "4.15"),
    ("Ubuntu LTS", "20.04", "5.4"),
    ("Ubuntu LTS", "22.04", "5.15"),
    ("Ubuntu LTS", "24.04", "6.8"),
    ("Debian", "4 Etch", "2.6.18"),
    ("Debian", "5 Lenny", "2.6.26"),
    ("Debian", "6 Squeeze", "2.6.32"),
    ("Debian", "7 Wheezy", "3.2"),
    ("Debian", "8 Jessie", "3.16"),
    ("Debian", "9 Stretch", "4.9"),
    ("Debian", "10 Buster", "4.19"),
    ("Debian", "11 Bullseye", "5.10"),
    ("Debian", "12 Bookworm", "6.1"),
    ("Debian", "13 Trixie", "6.12"),
    ("RHEL/CentOS/Rocky/Alma", "4", "2.6.9"),
    ("RHEL/CentOS/Rocky/Alma", "5", "2.6.18"),
    ("RHEL/CentOS/Rocky/Alma", "6", "2.6.32"),
    ("RHEL/CentOS/Rocky/Alma", "7", "3.10"),
    ("RHEL/CentOS/Rocky/Alma", "8", "4.18"),
    ("RHEL/CentOS/Rocky/Alma", "9", "5.14"),
    ("RHEL/CentOS/Rocky/Alma", "10", "6.12"),
    ("SUSE (SLES)", "10", "2.6.16"),
    ("SUSE (SLES)", "11", "2.6.27"),
    ("SUSE (SLES)", "12", "3.12"),
    ("SUSE (SLES)", "15", "4.12"),
];

/// Versão do OpenSSH empacotada em cada versão (o banner do SSH entrega a distro e esta versão).
static OPENSSH: &[(&str, &str, &str)] = &[
    ("Ubuntu", "4.7p1", "Ubuntu 8.04 LTS"),
    ("Ubuntu", "5.3p1", "Ubuntu 10.04 LTS"),
    ("Ubuntu", "5.9p1", "Ubuntu 12.04 LTS"),
    ("Ubuntu", "6.6p1", "Ubuntu 14.04 LTS"),
    ("Ubuntu", "6.6.1p1", "Ubuntu 14.04 LTS"),
    ("Ubuntu", "7.2p2", "Ubuntu 16.04 LTS"),
    ("Ubuntu", "7.6p1", "Ubuntu 18.04 LTS"),
    ("Ubuntu", "8.2p1", "Ubuntu 20.04 LTS"),
    ("Ubuntu", "8.9p1", "Ubuntu 22.04 LTS"),
    ("Ubuntu", "9.6p1", "Ubuntu 24.04 LTS"),
    ("Debian", "4.3p2", "Debian 4 Etch"),
    ("Debian", "5.1p1", "Debian 5 Lenny"),
    ("Debian", "5.5p1", "Debian 6 Squeeze"),
    ("Debian", "6.0p1", "Debian 7 Wheezy"),
    ("Debian", "6.7p1", "Debian 8 Jessie"),
    ("Debian", "7.4p1", "Debian 9 Stretch"),
    ("Debian", "7.9p1", "Debian 10 Buster"),
    ("Debian", "8.4p1", "Debian 11 Bullseye"),
    ("Debian", "9.2p1", "Debian 12 Bookworm"),
    ("Debian", "10.0p1", "Debian 13 Trixie"),
];

/// Nomes de distro procurados nos banners quando não dá para saber a versão.
const NAMES: [&str; 12] = [
    "Ubuntu",
    "Debian",
    "Red Hat",
    "CentOS",
    "Rocky",
    "AlmaLinux",
    "Fedora",
    "SUSE",
    "Alpine",
    "Raspbian",
    "Arch Linux",
    "Gentoo",
];

fn ver(s: &str) -> Option<Vec<u32>> {
    let v: Option<Vec<u32>> = s.split('.').map(|p| p.parse().ok()).collect();
    v.filter(|v| !v.is_empty())
}

/// Compara `k` com `b` só até o tamanho de `b`: 2.6.32.5 está "dentro" de 2.6.32.
fn cmp_prefix(k: &[u32], b: &[u32]) -> Ordering {
    for (i, x) in b.iter().enumerate() {
        match k.get(i).copied().unwrap_or(0).cmp(x) {
            Ordering::Equal => continue,
            o => return o,
        }
    }
    Ordering::Equal
}

/// Faixa de kernel de um palpite do -O: "Linux 2.6.9 - 2.6.33", "Linux 5.4", "DD-WRT (Linux 2.4.37)".
/// Sem número no nome, usa a geração da osclass ("5.X").
pub fn kernel_range(name: &str, generation: &str) -> Option<(Vec<u32>, Vec<u32>)> {
    let rest = &name[name.find("Linux")? + "Linux".len()..];
    let mut nums = rest
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !c.is_ascii_digit()))
        .filter_map(ver);
    match (nums.next(), nums.next()) {
        (Some(lo), Some(hi)) => Some((lo, hi)),
        (Some(one), None) => Some((one.clone(), one)),
        _ => {
            let g = ver(generation.strip_suffix(".X")?)?;
            Some((g.clone(), g))
        }
    }
}

/// Distros cujo kernel padrão cai na faixa do palpite, agrupadas: [(distro, [(versão, kernel)])].
pub fn candidates(
    name: &str,
    generation: &str,
) -> Vec<(&'static str, Vec<(&'static str, &'static str)>)> {
    let Some((lo, hi)) = kernel_range(name, generation) else {
        return vec![];
    };
    let mut out: Vec<(&str, Vec<(&str, &str)>)> = Vec::new();
    for (d, v, k) in RELEASES {
        let kv = ver(k).unwrap_or_default();
        if cmp_prefix(&kv, &lo) == Ordering::Less || cmp_prefix(&kv, &hi) == Ordering::Greater {
            continue;
        }
        match out.last_mut() {
            Some((last, list)) if last == d => list.push((v, k)),
            _ => out.push((d, vec![(v, k)])),
        }
    }
    out
}

/// Resumo curto: "Ubuntu LTS 6.06–10.04 · Debian 4–6 · RHEL/CentOS/Rocky/Alma 4–6".
pub fn summary(groups: &[(&str, Vec<(&str, &str)>)]) -> String {
    groups
        .iter()
        .map(|(d, list)| {
            let num = |v: &str| v.split(' ').next().unwrap_or(v).to_string();
            let first = num(list[0].0);
            let last = num(list[list.len() - 1].0);
            if first == last {
                format!("{d} {first}")
            } else {
                format!("{d} {first}–{last}")
            }
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Distro revelada pelos banners (-sV): (distro, de onde veio). Com versão vence sem versão.
pub fn from_banners(ports: &[Port]) -> Option<(String, String)> {
    let mut generic: Option<(String, String)> = None;
    for p in ports.iter().filter(|p| p.is_open()) {
        let text = format!("{} {} {}", p.product, p.version, p.extra);
        let from = format!("banner do {} ({})", p.service, p.version_text());
        // pacote Debian: "7.9p1 Debian 10+deb10u2"
        if let Some(i) = text.find("+deb") {
            let n: String = text[i + 4..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Some((_, v, _)) = RELEASES
                .iter()
                .find(|(d, v, _)| *d == "Debian" && v.split(' ').next() == Some(n.as_str()))
            {
                return Some((format!("Debian {v}"), from));
            }
        }
        if p.product == "OpenSSH" {
            let up = p.version.split_whitespace().next().unwrap_or("");
            if let Some((_, _, rel)) = OPENSSH
                .iter()
                .find(|(d, v, _)| *v == up && text.contains(d))
            {
                return Some((rel.to_string(), from));
            }
        }
        if generic.is_none()
            && let Some(n) = NAMES.iter().find(|n| text.contains(*n))
        {
            generic = Some((n.to_string(), from));
        }
    }
    generic
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faixa_do_kernel() {
        assert_eq!(
            kernel_range("Linux 2.6.9 - 2.6.33", ""),
            Some((vec![2, 6, 9], vec![2, 6, 33]))
        );
        assert_eq!(
            kernel_range("Linux 5.4", ""),
            Some((vec![5, 4], vec![5, 4]))
        );
        assert_eq!(
            kernel_range("DD-WRT (Linux 2.4.37)", ""),
            Some((vec![2, 4, 37], vec![2, 4, 37]))
        );
        assert_eq!(kernel_range("Linux", "5.X"), Some((vec![5], vec![5])));
        assert_eq!(kernel_range("Microsoft Windows 10", ""), None);
    }

    #[test]
    fn distros_do_kernel_2_6_9_a_2_6_33() {
        let c = candidates("Linux 2.6.9 - 2.6.33", "2.6.X");
        let names: Vec<&str> = c.iter().map(|(d, _)| *d).collect();
        assert_eq!(
            names,
            [
                "Ubuntu LTS",
                "Debian",
                "RHEL/CentOS/Rocky/Alma",
                "SUSE (SLES)"
            ]
        );
        assert_eq!(
            summary(&c),
            "Ubuntu LTS 6.06–10.04 · Debian 4–6 · RHEL/CentOS/Rocky/Alma 4–6 · SUSE (SLES) 10–11"
        );
        // limite de cima inclui 2.6.32.x; 3.x fica de fora
        let c = candidates("Linux 5.4 - 5.15", "");
        assert_eq!(
            summary(&c),
            "Ubuntu LTS 20.04–22.04 · Debian 11 · RHEL/CentOS/Rocky/Alma 9"
        );
        assert!(candidates("Linux 7.0", "").is_empty());
    }

    #[test]
    fn distro_pelo_banner() {
        let port = |product: &str, version: &str, extra: &str| Port {
            state: "open".into(),
            service: "ssh".into(),
            product: product.into(),
            version: version.into(),
            extra: extra.into(),
            ..Default::default()
        };
        let d = |p: Port| from_banners(&[p]).map(|x| x.0);
        assert_eq!(
            d(port(
                "OpenSSH",
                "8.9p1 Ubuntu 3ubuntu0.10",
                "Ubuntu Linux; protocol 2.0"
            ))
            .as_deref(),
            Some("Ubuntu 22.04 LTS")
        );
        assert_eq!(
            d(port("OpenSSH", "7.9p1 Debian 10+deb10u2", "protocol 2.0")).as_deref(),
            Some("Debian 10 Buster")
        );
        assert_eq!(
            d(port("Apache httpd", "2.4.57", "(Debian)")).as_deref(),
            Some("Debian")
        );
        assert_eq!(d(port("nginx", "1.18.0", "")), None);
        let mut closed = port("OpenSSH", "8.9p1 Ubuntu", "");
        closed.state = "closed".into();
        assert_eq!(d(closed), None);
    }
}
