//! Explica arquivos do sistema que costumam aparecer em investigações de disco.

const HINTS: &[(&str, &str)] = &[
    ("pagefile.sys", "Arquivo de paginação: uso intenso costuma indicar falta de RAM. Veja a aba Memória."),
    ("swapfile.sys", "Arquivo de troca de aplicativos da Microsoft Store."),
    ("hiberfil.sys", "Arquivo de hibernação e inicialização rápida."),
    ("$mft", "Índice de arquivos do NTFS: muitos arquivos sendo criados, listados ou alterados."),
    ("$logfile", "Diário do NTFS: muitas alterações em arquivos e pastas."),
    ("windows.edb", "Banco do Windows Search: indexação em andamento."),
    ("windows.db", "Banco do Windows Search: indexação em andamento."),
    (r"\softwaredistribution\", "Download ou instalação do Windows Update."),
    (r"\windows defender\", "Arquivos do Microsoft Defender: possível verificação antivírus."),
    (r"\system volume information\", "Pontos de restauração ou cópias de sombra."),
    (r"\windows\prefetch\", "Otimização de inicialização de programas (SysMain)."),
    (r"\winevt\logs\", "Log de eventos do Windows: veja se há erros repetidos no Visualizador de Eventos."),
    (".vhdx", "Disco virtual: atividade dentro de WSL, Docker ou Hyper-V."),
];

pub fn explain(file: &str) -> &'static str {
    let file = file.to_lowercase();
    HINTS.iter().find(|(fragment, _)| file.contains(fragment)).map_or("", |(_, text)| text)
}

#[cfg(test)]
mod tests {
    use super::explain;

    #[test]
    fn matches_any_case() {
        assert!(explain(r"C:\PageFile.sys").contains("falta de RAM"));
        assert!(explain(r"C:\$Mft").contains("NTFS"));
        assert_eq!(explain(r"C:\Users\a.txt"), "");
    }
}
