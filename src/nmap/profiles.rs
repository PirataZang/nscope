//! Perfis prontos. Aplicar um perfil mantém os alvos e restaura o resto ao padrão antes.

use super::catalog::{self, Values};

pub struct Profile {
    pub name: &'static str,
    pub short: &'static str,
    pub when: &'static str,
    /// Nível de ruído declarado (0 a 5); um teste confere com a estimativa calculada.
    pub noise: u8,
    pub recommended: bool,
    /// (id da opção, valor). Booleanos usam "1".
    pub set: &'static [(&'static str, &'static str)],
}

const fn pr(
    name: &'static str,
    short: &'static str,
    when: &'static str,
    noise: u8,
    set: &'static [(&'static str, &'static str)],
) -> Profile {
    Profile {
        name,
        short,
        when,
        noise,
        recommended: false,
        set,
    }
}

pub static PROFILES: &[Profile] = &[
    pr(
        "Restaurar padrão",
        "Volta todas as opções ao padrão (mantém os alvos).",
        "Para começar de novo.",
        2,
        &[],
    ),
    pr(
        "Descobrir hosts na rede",
        "Lista as máquinas ligadas, sem olhar portas.",
        "Primeiro passo ao mapear uma rede nova.",
        0,
        &[("tec", "sn")],
    ),
    Profile {
        recommended: true,
        ..pr(
            "Padrão com serviços",
            "As 1000 portas mais comuns, identificando serviço e versão.",
            "O melhor ponto de partida para a maioria dos casos.",
            3,
            &[("sV", "1")],
        )
    },
    pr(
        "Scan rápido",
        "Só as 100 portas mais comuns, em velocidade agressiva.",
        "Rede local confiável, quando você quer uma visão geral em segundos.",
        2,
        &[("pmode", "F"), ("T", "T4")],
    ),
    pr(
        "Versão rápida (leve)",
        "As 100 portas mais comuns com detecção de versão leve (intensidade 2).",
        "Para saber rápido o que roda em cada porta, sem a lista completa de sondas.",
        2,
        &[("pmode", "F"), ("sV", "1"), ("vlight", "1")],
    ),
    pr(
        "Todas as portas",
        "As 65535 portas, com versão dos serviços.",
        "Quando precisa achar serviços escondidos em portas incomuns.",
        5,
        &[("pmode", "all"), ("sV", "1"), ("T", "T4")],
    ),
    pr(
        "Auditoria com scripts",
        "Serviços e versão + scripts padrão (banners, certificados, títulos).",
        "Para entender melhor cada serviço encontrado.",
        4,
        &[("sC", "1"), ("sV", "1")],
    ),
    pr(
        "Reconhecimento completo",
        "Modo agressivo (-A): SO, versão, scripts e rota.",
        "Inventário detalhado de um alvo autorizado.",
        5,
        &[("A", "1"), ("T", "T4")],
    ),
    pr(
        "Detectar sistema operacional",
        "Adivinha o SO (Linux, Windows, roteador...) pela impressão digital do TCP/IP.",
        "Inventário de máquinas. Exige administrador e acerta mais com uma porta aberta e uma fechada.",
        3,
        &[("O", "1")],
    ),
    pr(
        "SO e versão dos serviços",
        "Sistema operacional com palpites aproximados, mais a versão de cada serviço.",
        "Quando quer o -A sem os scripts e o traceroute.",
        4,
        &[("sV", "1"), ("O", "1"), ("osg", "1")],
    ),
    pr(
        "SO em ritmo discreto",
        "SYN e detecção de SO só nos hosts promissores, em velocidade educada (-T2).",
        "Descobrir o SO fazendo menos barulho na rede. Leva mais tempo.",
        2,
        &[("tec", "sS"), ("O", "1"), ("osl", "1"), ("T", "T2")],
    ),
    pr(
        "TCP, UDP e SO em ritmo discreto",
        "100 portas TCP e UDP mais comuns e o SO, em velocidade educada (-T2).",
        "Inventário com UDP sem chamar atenção. Lento: UDP e -T2 somam espera.",
        2,
        &[
            ("tec", "sS"),
            ("sU", "1"),
            ("pmode", "F"),
            ("O", "1"),
            ("T", "T2"),
        ],
    ),
    pr(
        "Caça a vulnerabilidades",
        "Versão dos serviços + scripts da categoria vuln.",
        "Auditoria de segurança com autorização. Pode gerar alertas.",
        5,
        &[("sV", "1"), ("script", "vuln")],
    ),
    pr(
        "Discreto para teste autorizado",
        "SYN lento, sem ping, sem DNS e com pacotes fragmentados.",
        "Testes de intrusão em que reduzir a chance de detecção faz parte do escopo.",
        0,
        &[
            ("tec", "sS"),
            ("Pn", "1"),
            ("dns", "n"),
            ("T", "T2"),
            ("f", "1"),
        ],
    ),
    pr(
        "UDP: portas comuns",
        "As 50 portas UDP mais comuns (DNS, SNMP, NTP...).",
        "Para achar serviços que não usam TCP. Demora.",
        2,
        &[("sU", "1"), ("pmode", "top"), ("topn", "50")],
    ),
    pr(
        "DNS, NTP, SNMP e VPN (UDP)",
        "Portas UDP 53, 123, 161 e 500 com scripts que leem dados de cada serviço.",
        "Servidores de infraestrutura que só respondem por UDP.",
        3,
        &[
            ("sU", "1"),
            ("pmode", "lista"),
            ("plist", "53,123,161,500"),
            ("script", "dns-nsid,ntp-info,snmp-info"),
        ],
    ),
    pr(
        "Mapear regras de firewall",
        "ACK scan: mostra portas filtradas x não filtradas.",
        "Para entender o que o firewall deixa passar.",
        1,
        &[("tec", "sA"), ("pmode", "F")],
    ),
    pr(
        "Sites e HTTPS",
        "Portas web com título, cabeçalhos, métodos HTTP e certificado.",
        "Inventário de servidores web.",
        3,
        &[
            ("pmode", "lista"),
            ("plist", "80,443,8080,8443"),
            ("sV", "1"),
            ("script", "http-title,http-headers,http-methods,ssl-cert"),
        ],
    ),
    pr(
        "Windows e SMB",
        "Compartilhamento de arquivos, área de trabalho remota e dados do SO.",
        "Redes Windows.",
        3,
        &[
            ("pmode", "lista"),
            ("plist", "139,445,3389"),
            ("sV", "1"),
            ("script", "smb-os-discovery,smb-security-mode,smb-protocols"),
        ],
    ),
    pr(
        "Bancos de dados",
        "MySQL, PostgreSQL, SQL Server, Oracle, Redis, Elasticsearch e MongoDB, com versão e dados básicos.",
        "Achar bancos expostos na rede.",
        3,
        &[
            ("pmode", "lista"),
            ("plist", "1433,1521,3306,5432,6379,9200,27017"),
            ("sV", "1"),
            ("script", "mysql-info,ms-sql-info,redis-info,mongodb-info"),
        ],
    ),
    pr(
        "Acesso remoto (SSH, RDP, VNC)",
        "SSH, Telnet, RDP e VNC com versão, chaves e algoritmos aceitos.",
        "Auditar por onde a máquina aceita login remoto.",
        3,
        &[
            ("pmode", "lista"),
            ("plist", "22,23,3389,5900"),
            ("sV", "1"),
            (
                "script",
                "ssh-hostkey,ssh2-enum-algos,rdp-enum-encryption,vnc-info",
            ),
        ],
    ),
    pr(
        "Só listar alvos",
        "Resolve e lista os alvos sem enviar pacotes.",
        "Conferir o escopo antes de escanear.",
        0,
        &[("tec", "sL")],
    ),
    pr(
        "Descobrir hosts que bloqueiam ping",
        "Descoberta por TCP SYN e ACK em portas comuns, para hosts que ignoram ICMP.",
        "Quando \"Descobrir hosts\" acha poucas máquinas por causa do firewall.",
        0,
        &[("tec", "sn"), ("PS", "22,80,443,3389"), ("PA", "80")],
    ),
    pr(
        "Rota até o alvo",
        "Descobre os hosts e mostra os roteadores no caminho até cada um, sem olhar portas.",
        "Entender a topologia ou achar onde o tráfego é bloqueado.",
        0,
        &[("tec", "sn"), ("traceroute", "1")],
    ),
    pr(
        "IPv6",
        "Scan padrão com serviços, em IPv6.",
        "Alvos IPv6 (-6).",
        3,
        &[("six", "1"), ("sV", "1")],
    ),
    pr(
        "Padrão + relatórios salvos",
        "Scan padrão com motivo de cada estado e arquivos nos 3 formatos.",
        "Quando o resultado precisa ser guardado ou entregue.",
        3,
        &[
            ("sV", "1"),
            ("reason", "1"),
            ("v", "v1"),
            ("oA", "relatorio"),
        ],
    ),
];

/// Recurso que a aba Editar liga e desliga sobre o comando atual (sem restaurar o resto).
pub struct Addon {
    pub group: &'static str,
    pub label: &'static str,
    pub id: &'static str,
    /// Valor que liga o recurso; desligar volta a opção ao padrão.
    pub val: &'static str,
}

const fn ad(
    group: &'static str,
    label: &'static str,
    id: &'static str,
    val: &'static str,
) -> Addon {
    Addon {
        group,
        label,
        id,
        val,
    }
}

pub static ADDONS: &[Addon] = &[
    ad("Técnica", "SYN meio-aberto", "tec", "sS"),
    ad("Técnica", "Conexão completa", "tec", "sT"),
    ad("Técnica", "Só descobrir hosts", "tec", "sn"),
    ad("Técnica", "UDP", "sU", "1"),
    ad("Técnica", "ACK (firewall)", "tec", "sA"),
    ad("Detecção", "Sistema operacional", "O", "1"),
    ad("Detecção", "Versão dos serviços", "sV", "1"),
    ad("Detecção", "Scripts padrão", "sC", "1"),
    ad("Detecção", "Rota até o alvo", "traceroute", "1"),
    ad("Detecção", "Modo agressivo", "A", "1"),
    ad("Portas", "100 mais comuns", "pmode", "F"),
    ad("Portas", "Todas as 65535", "pmode", "all"),
    ad("Velocidade", "Paranoica", "T", "T0"),
    ad("Velocidade", "Furtiva", "T", "T1"),
    ad("Velocidade", "Educada", "T", "T2"),
    ad("Velocidade", "Agressiva", "T", "T4"),
    ad("Velocidade", "Insana", "T", "T5"),
    ad("Discrição", "Sem ping", "Pn", "1"),
    ad("Discrição", "Sem DNS", "dns", "n"),
    ad("Discrição", "Fragmentar pacotes", "f", "1"),
    ad("Discrição", "Embaralhar alvos", "randhosts", "1"),
    ad("Saída", "Só portas abertas", "open", "1"),
    ad("Saída", "Motivo de cada estado", "reason", "1"),
    ad("Saída", "Detalhado", "v", "v1"),
];

impl Addon {
    pub fn on(&self, v: &Values) -> bool {
        v.get(self.id) == self.val
    }
    /// Flag que o recurso põe no comando.
    pub fn flag(&self) -> &'static str {
        catalog::get(self.id).map_or("", |o| o.choice(self.val).map_or(o.flag, |c| c.flag))
    }
    /// Valores com o recurso trocado: liga (substituindo outra escolha da mesma opção) ou desliga.
    pub fn toggle(&self, v: &Values) -> Values {
        let mut n = v.clone();
        if self.on(v) {
            n.reset(self.id);
        } else {
            n.set(self.id, self.val);
        }
        n
    }
}

/// Opções preservadas ao aplicar um perfil.
const KEEP: [&str; 5] = ["targets", "iL", "iR", "exclude", "excludefile"];

pub fn apply(p: &Profile, current: &Values) -> Values {
    let mut v = Values::default();
    for id in KEEP {
        v.set(id, current.get(id));
    }
    for (id, val) in p.set {
        v.set(id, *val);
    }
    v
}

/// Perfil em uso: o primeiro cujas opções batem exatamente com as atuais.
/// "Restaurar padrão" (o primeiro) é uma ação, não um perfil, e nunca aparece como em uso.
pub fn active(current: &Values) -> Option<usize> {
    PROFILES
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, p)| apply(p, current) == *current)
        .map(|(i, _)| i)
}

pub fn find(name: &str) -> Option<&'static Profile> {
    let n = name.to_lowercase();
    PROFILES
        .iter()
        .find(|p| p.name.to_lowercase() == n)
        .or_else(|| PROFILES.iter().find(|p| p.name.to_lowercase().contains(&n)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nmap::{catalog, command, noise};

    #[test]
    fn perfis_com_ids_validos() {
        assert_eq!(PROFILES.len(), 26);
        assert_eq!(PROFILES.iter().filter(|p| p.recommended).count(), 1);
        for p in PROFILES {
            for (id, val) in p.set {
                let o = catalog::get(id).unwrap_or_else(|| panic!("{}: id {id}", p.name));
                if o.kind == catalog::Kind::Choice {
                    assert!(o.choice(val).is_some(), "{}: valor {val} em {id}", p.name);
                }
            }
        }
    }

    #[test]
    fn recursos_do_editor_ligam_desligam_e_mudam_o_ruido() {
        for a in ADDONS {
            let o = catalog::get(a.id).unwrap_or_else(|| panic!("{}", a.id));
            assert!(o.kind != catalog::Kind::Choice || o.choice(a.val).is_some());
            assert!(!a.flag().is_empty(), "{}", a.label);
        }
        let get = |l: &str| ADDONS.iter().find(|a| a.label == l).unwrap();
        let mut v = Values::default();
        for l in ["UDP", "Sistema operacional", "Agressiva", "Educada"] {
            v = get(l).toggle(&v);
        }
        assert_eq!(
            command::display(&command::build(&v)),
            "nmap -sU -O -T2 scanme.nmap.org",
            "Educada substitui Agressiva"
        );
        let quieter = noise::estimate(&v).score;
        assert!(quieter < noise::estimate(&get("Educada").toggle(&v)).score);
        assert!(!get("Educada").on(&get("Educada").toggle(&v)));
    }

    #[test]
    fn ruido_declarado_bate_com_o_calculado() {
        let bad: Vec<String> = PROFILES
            .iter()
            .filter_map(|p| {
                let got = noise::estimate(&apply(p, &Values::default())).level;
                (got != p.noise)
                    .then(|| format!("{}: declarado {} calculado {got}", p.name, p.noise))
            })
            .collect();
        assert!(bad.is_empty(), "{bad:?}");
    }

    #[test]
    fn aplicar_mantem_alvos_e_restaura_o_resto() {
        let mut cur = Values::default();
        cur.set("targets", "192.0.2.10");
        cur.set("exclude", "192.0.2.1");
        cur.set("T", "T5");
        cur.set("oN", "x.txt");
        let v = apply(find("rápido").unwrap(), &cur);
        assert_eq!(
            command::display(&command::build(&v)),
            "nmap -F -T4 --exclude 192.0.2.1 192.0.2.10"
        );
        assert_eq!(v.get("oN"), "");
    }

    #[test]
    fn comandos_dos_perfis_principais() {
        let d = |n: &str| {
            command::display(&command::build(&apply(
                find(n).unwrap(),
                &Values::default(),
            )))
        };
        assert_eq!(d("Padrão com serviços"), "nmap -sV scanme.nmap.org");
        assert_eq!(d("Discreto para"), "nmap -sS -Pn -n -T2 -f scanme.nmap.org");
        assert_eq!(d("TCP, UDP e SO"), "nmap -sS -sU -F -O -T2 scanme.nmap.org");
        assert_eq!(d("Mapear"), "nmap -sA -F scanme.nmap.org");
        assert_eq!(
            d("Sites"),
            "nmap -p 80,443,8080,8443 -sV --script=http-title,http-headers,http-methods,ssl-cert scanme.nmap.org"
        );
        assert_eq!(
            d("relatórios"),
            "nmap -sV -oA relatorio -v --reason scanme.nmap.org"
        );
    }
}
