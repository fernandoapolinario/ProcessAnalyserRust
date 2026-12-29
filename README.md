# ProcessAnalyser (Rust)

**Descubra o que está deixando o seu Windows lento: qual processo, qual arquivo e por quê.**

Versão em Rust do ProcessAnalyser, escrito originalmente em C# e WPF. Tem as mesmas funções, em um executável de cerca de 13 MB (o original tem 64 MB) que não depende do .NET.

## Como usar

1. Execute `ProcessAnalyser.exe`. Não é preciso instalar nada.
2. Clique em **Reiniciar como administrador** para ver os arquivos e o tráfego de cada processo.

**Requisitos:** Windows 10 ou 11 de 64 bits.

O executável não tem assinatura digital, então o SmartScreen pode exibir um aviso ao abri-lo.

## O que ele faz

| Recurso | O que mostra por processo |
|---|---|
| **CPU** | Uso, núcleos ocupados e os serviços dentro de cada `svchost` |
| **Memória** | RAM, memória privada e quanto cresceu no período |
| **Disco** | Arquivos acessados, leitura, gravação e % do tempo de disco |
| **GPU** | Uso, memória de vídeo e mecanismo (3D, vídeo, cópia) |
| **Rede** | Endereços remotos, dados recebidos e enviados |

- **Diagnóstico em texto:** aponta a causa provável e sinais como falta de RAM, disco lento, possível vazamento de memória ou programa preso em um núcleo.
- **O que é este processo:** explica o que o processo faz, por que pode estar pesado e se é seguro finalizá-lo.
- **Alerta de disfarce:** avisa quando um programa usa o nome de um componente do Windows, mas está fora da pasta do sistema.
- **Processos agrupados:** soma os processos do mesmo programa, com opção de expandir e ordenar.
- **Hardware:** modelo dos componentes, temperatura de discos e GPUs e alertas de saúde dos discos.
- **Pausar:** congela a tela para investigar um pico.
- **Copiar relatório:** gera um texto pronto para colar em um chamado.
- **Teclado:** setas para cima e para baixo escolhem o processo; direita e esquerda expandem e recolhem o grupo.

Sem administrador, só ficam indisponíveis os arquivos e o tráfego de rede por processo.

### Linha de comando

Gera o relatório sem abrir a janela, com a média dos segundos informados (de 1 a 60; o padrão é 10):

```powershell
.\ProcessAnalyser.exe --relatorio C:\Temp\relatorio.txt 30
```

## Tecnologias

| Tecnologia | Para que é usada |
|---|---|
| **[egui](https://github.com/emilk/egui)** sobre DirectX 12 | Interface |
| **ETW** (Event Tracing for Windows), direto pela API | Ligar cada operação de disco e rede ao processo e ao arquivo |
| **PDH** (contadores de desempenho) | Uso de CPU, disco e GPU |
| **WMI**, com a crate [wmi](https://github.com/ohadravid/wmi-rs) | Modelos de hardware, saúde dos discos e serviços |
| **API do Windows**, com a crate [windows](https://github.com/microsoft/windows-rs) | Processos, memória, rede e temperaturas |

## Compilar

Requer o [Rust](https://rustup.rs) com o toolchain MSVC.

```powershell
cargo run               # Executar
cargo test              # Testes
cargo build --release   # Gera target\release\ProcessAnalyser.exe
```

### Estrutura

```
src/collector/   Coleta de dados: ETW, contadores, processos e hardware
src/analysis/    Ranking, diagnóstico, explicações dos processos e relatório
src/ui/          Janela, gráfico e tema
assets/          Ícone
```

## Limitações

- **Temperatura da CPU:** não é exibida, pois exigiria instalar um driver de kernel.
- **Gravações em cache:** o Windows grava muitos dados em nome do processo `System`. O app aponta o último processo que escreveu no arquivo, o que é uma estimativa.
- **Rede:** analisa o adaptador principal, e o percentual é relativo à velocidade da placa, não do plano de internet.
- **Fabricante:** é o que o próprio arquivo declara; a assinatura digital não é verificada.

## Privacidade

O ProcessAnalyser não envia dados. O botão **Pesquisar na web** abre o navegador com o nome do processo, e só quando você clica. O relatório copiado contém nomes de processos, caminhos de arquivos e endereços de rede: revise antes de compartilhar.
