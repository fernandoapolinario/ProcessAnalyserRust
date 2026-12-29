//! Explicações dos processos mais comuns em investigações de desempenho.

use crate::win;

#[derive(Debug)]
pub struct KnownProcess {
    pub name: &'static str,
    /// O que o processo faz.
    pub what: &'static str,
    /// Causas comuns de uso alto e o que fazer.
    pub high_usage: &'static str,
    /// Consequência de finalizar.
    pub ending: &'static str,
    /// Só deveria ser executado a partir da pasta do Windows.
    pub windows_only: bool,
}

/// Acrescentado ao nome de processos que já encerraram.
pub const ENDED_SUFFIX: &str = " (encerrado)";

const CRITICAL: &str = "Não. É essencial: finalizar trava ou reinicia o Windows.";
const RESTARTS: &str = "Pode, mas o Windows costuma abri-lo de novo.";
const LOSES_WORK: &str = "Pode, mas o que não foi salvo será perdido.";
const BROWSER_USAGE: &str = "Abas pesadas, vídeos e extensões. O gerenciador de tarefas do próprio navegador (Shift+Esc) mostra qual aba é a responsável.";

macro_rules! browser {
    ($name:literal) => {
        concat!(
            "Navegador ",
            $name,
            ". ",
            "Cada aba, extensão e função interna usa um processo separado, por isso há vários."
        )
    };
}

const fn known(
    name: &'static str,
    what: &'static str,
    high_usage: &'static str,
    ending: &'static str,
    windows_only: bool,
) -> KnownProcess {
    KnownProcess { name, what, high_usage, ending, windows_only }
}

const KNOWN: &[KnownProcess] = &[
    // Núcleo do Windows
    known(
        "System",
        "O núcleo do Windows e os drivers de hardware. Também grava no disco dados que outros programas deixaram no cache.",
        "Normalmente é driver com problema (rede, armazenamento, vídeo) ou muita gravação de outros programas.",
        CRITICAL,
        false,
    ),
    known(
        "Registry",
        "Mantém o Registro do Windows na memória.",
        "Raro. Algum programa pode estar lendo ou gravando no Registro sem parar.",
        CRITICAL,
        false,
    ),
    known(
        "Secure System",
        "Área isolada que protege senhas e chaves do Windows (segurança baseada em virtualização).",
        "O consumo de memória é fixo e normal.",
        CRITICAL,
        false,
    ),
    known(
        "Memory Compression",
        "Comprime páginas de memória pouco usadas para evitar o uso do disco.",
        "Indica que a RAM está ficando cheia. Feche programas pesados.",
        CRITICAL,
        false,
    ),
    known(
        "smss",
        "Gerenciador de sessões: prepara o ambiente de cada usuário na inicialização.",
        "Não é esperado.",
        CRITICAL,
        true,
    ),
    known(
        "csrss",
        "Componente básico do Windows que dá suporte a janelas e consoles.",
        "Não é esperado em CPU. Uso de GPU baixo é normal.",
        CRITICAL,
        true,
    ),
    known("wininit", "Inicia os serviços essenciais do Windows.", "Não é esperado.", CRITICAL, true),
    known("winlogon", "Cuida da entrada, da saída e do bloqueio de tela.", "Não é esperado.", CRITICAL, true),
    known(
        "services",
        "Gerenciador que inicia e controla todos os serviços do Windows.",
        "Algum serviço pode estar falhando e reiniciando sem parar. Veja o Visualizador de Eventos.",
        CRITICAL,
        true,
    ),
    known(
        "lsass",
        "Autoridade de segurança: valida senhas e permissões.",
        "Muitas autenticações, comum em servidores. Em PC doméstico, faça uma verificação antivírus.",
        CRITICAL,
        true,
    ),
    known(
        "svchost",
        "Hospedeiro de serviços do Windows. Vários deles rodam ao mesmo tempo, cada um com um ou mais serviços.",
        "Quem consome é o serviço hospedado. Veja a lista de serviços abaixo (em um grupo, expanda e escolha um processo).",
        "Evite. Os serviços hospedados param. Prefira reiniciar o serviço específico em services.msc.",
        true,
    ),
    known(
        "dwm",
        "Gerenciador de janelas: desenha a área de trabalho, transparências e animações.",
        "Muitas janelas, vários monitores, alta taxa de atualização ou driver de vídeo desatualizado.",
        "Evite. A tela pisca e janelas podem fechar.",
        true,
    ),
    known(
        "explorer",
        "O Explorador de Arquivos, a barra de tarefas e a área de trabalho.",
        "Pastas com muitas fotos ou vídeos, ou extensões de outros programas no menu do botão direito.",
        "Pode. A barra de tarefas some e costuma voltar sozinha.",
        true,
    ),
    known(
        "sihost",
        "Dá suporte à interface do Windows, como o menu Iniciar e a central de notificações.",
        "Não é esperado.",
        RESTARTS,
        true,
    ),
    known(
        "fontdrvhost",
        "Processa fontes em um ambiente isolado.",
        "Uma fonte corrompida pode causar isso.",
        RESTARTS,
        true,
    ),
    known(
        "ctfmon",
        "Entrada de texto: idioma do teclado, emojis e escrita à mão.",
        "Não é esperado.",
        "Evite. A digitação pode parar em alguns programas.",
        true,
    ),
    known(
        "conhost",
        "Janela usada por programas de linha de comando.",
        "O responsável é o programa de linha de comando ligado a ele.",
        "Pode, mas fecha o programa de linha de comando.",
        true,
    ),
    known(
        "dllhost",
        "Executa componentes do Windows em separado, como a geração de miniaturas.",
        "Um vídeo ou imagem corrompida pode travar a geração de miniaturas.",
        RESTARTS,
        true,
    ),
    known(
        "rundll32",
        "Executa uma função de uma biblioteca (DLL). O que importa é qual: veja a linha de comando abaixo.",
        "Depende da DLL. Desconfie se ela estiver em uma pasta temporária.",
        "Depende da DLL.",
        true,
    ),
    known(
        "taskhostw",
        "Executa tarefas agendadas do Windows.",
        "Uma tarefa agendada está em andamento; costuma terminar sozinha.",
        RESTARTS,
        true,
    ),
    known(
        "RuntimeBroker",
        "Controla as permissões dos aplicativos da Microsoft Store.",
        "Algum aplicativo da Store está com problema.",
        RESTARTS,
        true,
    ),
    known(
        "ApplicationFrameHost",
        "Desenha a moldura dos aplicativos da Microsoft Store.",
        "Não é esperado.",
        "Pode, mas fecha os aplicativos da Store abertos.",
        true,
    ),
    known(
        "audiodg",
        "Processa o áudio e seus efeitos.",
        "Efeitos de som do driver. Tente desativar os aprimoramentos de áudio.",
        "Pode. O som é interrompido e costuma voltar.",
        true,
    ),
    known(
        "spoolsv",
        "Fila de impressão.",
        "Um documento pode estar preso na fila. Limpe-a.",
        "Pode, mas interrompe as impressões.",
        true,
    ),
    known(
        "WmiPrvSE",
        "Responde a consultas sobre o computador feitas por outros programas (WMI).",
        "Algum programa de monitoramento está consultando demais.",
        RESTARTS,
        true,
    ),
    known(
        "Taskmgr",
        "Gerenciador de Tarefas do Windows.",
        "É normal usar um pouco de CPU enquanto está aberto.",
        "Pode, sem problemas.",
        true,
    ),
    // Segurança, atualização e indexação
    known(
        "MsMpEng",
        "Microsoft Defender, o antivírus do Windows.",
        "Verificação em andamento, ou um programa que cria muitos arquivos. Pastas de compilação confiáveis podem ser excluídas da verificação.",
        "Não é permitido. É o processo que protege o computador.",
        false,
    ),
    known("NisSrv", "Inspeção de rede do Microsoft Defender.", "Muito tráfego de rede.", "Não é permitido.", false),
    known("SecurityHealthService", "Informa o estado da Segurança do Windows.", "Não é esperado.", RESTARTS, true),
    known(
        "TiWorker",
        "Instala atualizações e componentes do Windows.",
        "Normal durante e logo após o Windows Update. Deixe terminar.",
        "Evite. Interromper pode corromper a atualização.",
        true,
    ),
    known(
        "TrustedInstaller",
        "Instala e protege arquivos do Windows.",
        "Normal durante atualizações.",
        "Evite. Interromper pode corromper a atualização.",
        true,
    ),
    known(
        "CompatTelRunner",
        "Coleta dados de compatibilidade e diagnóstico para a Microsoft.",
        "Roda de vez em quando e usa bastante disco; termina sozinho.",
        "Pode, sem problemas.",
        true,
    ),
    known(
        "SearchIndexer",
        "Indexa arquivos para a pesquisa do Windows.",
        "Normal após instalar programas ou copiar muitos arquivos.",
        RESTARTS,
        true,
    ),
    known("SearchHost", "Janela de pesquisa do Windows.", "Não é esperado.", RESTARTS, true),
    known("StartMenuExperienceHost", "Menu Iniciar.", "Não é esperado.", RESTARTS, true),
    known("TextInputHost", "Painel de emojis, teclado virtual e ditado.", "Não é esperado.", RESTARTS, true),
    // Programas comuns
    known("brave", browser!("Brave"), BROWSER_USAGE, LOSES_WORK, false),
    known("chrome", browser!("Google Chrome"), BROWSER_USAGE, LOSES_WORK, false),
    known("msedge", browser!("Microsoft Edge"), BROWSER_USAGE, LOSES_WORK, false),
    known(
        "firefox",
        browser!("Mozilla Firefox"),
        "Abas pesadas, vídeos e extensões. A página about:processes mostra a aba responsável.",
        LOSES_WORK,
        false,
    ),
    known(
        "msedgewebview2",
        "Componente do Edge que outros programas usam para mostrar páginas web dentro deles.",
        "O responsável é o programa que o abriu: veja \"Aberto por\".",
        "Pode, mas o programa que o usa pode parar de funcionar.",
        false,
    ),
    known(
        "OneDrive",
        "Sincroniza arquivos com a nuvem da Microsoft.",
        "Sincronização em andamento, sobretudo com muitos arquivos pequenos.",
        "Pode. A sincronização para até ele ser aberto de novo.",
        false,
    ),
    known(
        "claude",
        "Claude, assistente da Anthropic (aplicativo ou Claude Code).",
        "Uma tarefa em andamento.",
        LOSES_WORK,
        false,
    ),
    known(
        "Code",
        "Editor Visual Studio Code. Usa vários processos.",
        "Extensões ou indexação de projetos grandes. Veja Ajuda > Abrir Gerenciador de Processos.",
        LOSES_WORK,
        false,
    ),
    known("devenv", "Visual Studio.", "Compilação, análise de código ou extensões.", LOSES_WORK, false),
    known(
        "VBCSCompiler",
        "Servidor de compilação do C#. Fica aberto para acelerar as próximas compilações.",
        "Compilação em andamento.",
        "Pode, sem problemas.",
        false,
    ),
    known(
        "MSBuild",
        "Compilador de projetos .NET e Visual Studio. Pode ficar aberto após a compilação.",
        "Compilação em andamento.",
        "Pode, se nada estiver compilando.",
        false,
    ),
    known(
        "dotnet",
        "Executa programas feitos em .NET.",
        "Depende do programa: veja a linha de comando.",
        LOSES_WORK,
        false,
    ),
    known(
        "node",
        "Executa programas em JavaScript (Node.js).",
        "Depende do programa: veja a linha de comando.",
        LOSES_WORK,
        false,
    ),
    known("python", "Executa programas em Python.", "Depende do programa: veja a linha de comando.", LOSES_WORK, false),
    known("java", "Executa programas em Java.", "Depende do programa: veja a linha de comando.", LOSES_WORK, false),
    known(
        "powershell",
        "Terminal e scripts do Windows PowerShell.",
        "Um script em execução. Se você não abriu nenhum, confira a linha de comando e \"Aberto por\".",
        LOSES_WORK,
        true,
    ),
    known(
        "cmd",
        "Prompt de Comando do Windows.",
        "Um script em execução. Se você não abriu nenhum, confira a linha de comando e \"Aberto por\".",
        LOSES_WORK,
        true,
    ),
    known(
        "WindowsTerminal",
        "Terminal do Windows, que hospeda PowerShell, Prompt de Comando e WSL.",
        "Muito texto sendo exibido.",
        "Pode, mas fecha todos os terminais abertos.",
        false,
    ),
    known(
        "vmmem",
        "Memória e CPU usadas por máquinas virtuais, como WSL e Docker.",
        "O consumo vem de dentro da máquina virtual. Para o WSL, use wsl --shutdown.",
        "Não diretamente. Desligue a máquina virtual.",
        false,
    ),
    known(
        "vmmemWSL",
        "Memória e CPU usadas pelo WSL (Linux no Windows).",
        "O consumo vem de programas no Linux. Para liberar, use wsl --shutdown.",
        "Não diretamente. Use wsl --shutdown.",
        false,
    ),
    known(
        "sqlservr",
        "Banco de dados Microsoft SQL Server.",
        "Consultas pesadas. Por padrão, ele também ocupa toda a RAM que puder; dá para definir um limite.",
        "Evite. Pare pelo serviço, para não interromper gravações.",
        false,
    ),
    known(
        "steam",
        "Loja e biblioteca de jogos Steam.",
        "Download, instalação ou atualização de jogos.",
        "Pode, mas interrompe downloads.",
        false,
    ),
    known(
        "Discord",
        "Aplicativo de conversa Discord.",
        "Chamadas de vídeo e compartilhamento de tela.",
        "Pode, mas encerra a chamada.",
        false,
    ),
    known(
        "ms-teams",
        "Microsoft Teams.",
        "Reuniões, vídeo e compartilhamento de tela.",
        "Pode, mas encerra a reunião.",
        false,
    ),
    known("ProcessAnalyser", "Este aplicativo.", "Costuma ser maior logo após abrir.", "Pode, sem problemas.", false),
];

pub fn find(name: &str) -> Option<&'static KnownProcess> {
    let name = name.strip_suffix(ENDED_SUFFIX).unwrap_or(name);
    KNOWN.iter().find(|k| k.name.eq_ignore_ascii_case(name))
}

/// Um processo com nome de componente do Windows fora da pasta do Windows é suspeito.
pub fn is_out_of_place(name: &str, path: &str) -> bool {
    let windows = format!("{}\\", win::windows_directory().display()).to_lowercase();
    find(name).is_some_and(|k| k.windows_only) && !path.to_lowercase().starts_with(&windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ignoring_case_and_ended_suffix() {
        assert_eq!(find("SVCHOST (encerrado)").unwrap().name, "svchost");
        assert!(find("programa-qualquer").is_none());
    }

    #[test]
    fn flags_windows_names_outside_windows() {
        assert!(is_out_of_place("svchost", r"C:\Temp\svchost.exe"));
        assert!(is_out_of_place("svchost", r"C:\Windows2\svchost.exe"));
        let real = win::windows_directory().join(r"System32\svchost.exe");
        assert!(!is_out_of_place("svchost", &real.to_str().unwrap().to_uppercase()));
        assert!(!is_out_of_place("chrome", r"C:\Temp\chrome.exe"));
    }
}
