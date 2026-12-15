INSTALLER
=========

Builds RiskGateSetup.exe -- a Windows bootstrapper that installs the desktop client, the
laboratory definition and the configuration onto a machine that has none of the development
toolchain.

  Project            | Output                      | What it is
  -------------------+-----------------------------+--------------------------------------------------
  RiskGate.Doctor    | RiskGate.Doctor.exe (14 MB) | Audits the machine and installs the prerequisites
  RiskGate.Installer | RiskGate.msi (62 MB)        | The Windows Installer package
  RiskGate.Bundle    | RiskGateSetup.exe (68 MB)   | The bootstrapper a user runs

Built with WiX Toolset v5. Both are SDK-style .wixproj files, so they build with dotnet
build and need no Visual Studio extension.

    dotnet tool install --global wix --version 5.*
    dotnet build RiskGate.Bundle\RiskGate.Bundle.wixproj -c Release

The bundle takes a project reference on the MSI and the MSI publishes the client before
packaging, so one command produces everything and none of the three can be stale relative
to the others.

============================================================================================

Why WiX v5 and not v6 or v7
---------------------------

WiX v6 introduced the Open Source Maintenance Fee: v6 and v7 refuse to build until an OSMF
EULA is accepted, and that agreement carries a paid obligation for commercial use. v5 is
the last release without it, is fully capable of everything here, and leaves a dissertation
artefact free of a licence commitment it has no reason to carry.

============================================================================================

What gets installed
-------------------

    C:\Program Files\RiskGate\
        RiskGate.Desktop.exe        the client, and the .NET runtime it carries
        RiskGate.ProbeUi.exe        the real-certificate comparison window
        RiskGate.Probe.exe          the same comparison at the command line
        RiskGate.Doctor.exe         the prerequisite checker
        config\risk_config.yaml     the single source of truth, read by all of them
        lab\docker-compose.yml      the eight-service laboratory
        lab\...                     NGINX, Keycloak, step-ca, the risk engine, the demos
        docs\RESULTS.txt             the measured data behind Chapter 6
        source\RiskGate-source.zip  the code that produced everything above

The source archive is built by make-source-zip.ps1 during the package build, for the same
reason the publish is a build dependency: an archive assembled by hand would eventually
ship a copy of the code that did not produce the binaries beside it. It excludes bin, obj
and artifacts -- outputs, not sources -- and carries 162 files in 3 MB: the model, the PKI
layer, the client, the certificate probe and its window, both test suites, the laboratory
definition, the configuration and the documents.

A dissertation artefact that installs four executables with no way to read them is only
half handed over.

One product, one folder, one runtime, one configuration file. The certificate window is
published into the same directory as the client rather than into a private folder of its
own: both are net8.0 win-x64, so a separate self-contained copy would be some 150 MB of
byte-identical runtime sitting beside the first. Two executables share one runtime happily
-- each reads its own .runtimeconfig.json and .deps.json, and only the small application
assemblies differ. The installed package is 62 MB rather than the ~120 MB it would
otherwise be.

They also read the same config\risk_config.yaml by the same walk-up search, so the client
and the certificate window cannot be scoring against different weights.

The flat shape is what makes the install need no post-install fixing.
DockerStackController.DiscoverRepositoryRoot walks up from the executable looking for
config\risk_config.yaml beside lab\docker-compose.yml. In a development checkout it finds
them four levels up; here it finds them immediately. Neither case is special-cased, and the
installed client reports its own path on start-up so the resolution is visible rather than
assumed.

Also installed: a RiskGate Start Menu folder holding three entries -- the client, RiskGate
-- real certificate check, and RiskGate -- check prerequisites -- plus an optional desktop
shortcut and an Add/Remove Programs entry that uninstalls cleanly.

============================================================================================

Every prerequisite, and how it is handled
-----------------------------------------

Measured against the artefact rather than assumed: seven host ports from
lab/docker-compose.yml, eight container images totalling ~5.5 GB, and the WSL 2 chain
Docker Desktop sits on.

  Prerequisite                  | Handled how
  ------------------------------+------------------------------------------------------------------------------------------------------------------------------------------------------------------
  64-bit Windows                | Checked. Blocker.
  Windows 10 21H2 (build 19044) | Checked, in the bundle and the Doctor. Blocker: below this there is no WSL 2 backend, so installing would only defer the failure.
  Hardware virtualization       | Checked. Blocker, and the one thing nothing can fix in software -- it names the firmware setting to change.
  VirtualMachinePlatform        | Enabled via DISM. Needs a restart.
  Windows Subsystem for Linux   | Enabled via DISM. Needs a restart.
  WSL 2 kernel                  | Installed with wsl --install --no-distribution, then --set-default-version 2.
  Docker Desktop                | Downloaded and installed silently when absent (install --quiet --accept-license).
  Docker engine running         | Started, then waited on -- the daemon accepts connections tens of seconds after the window appears.
  .NET 8 desktop runtime        | Carried in the payload. Both the client and the Doctor are self-contained, so a machine with no .NET at all runs them. Nothing downloaded, no version negotiated.
  Visual C++ runtime            | Nothing to do. vcruntime140.dll and ucrtbase.dll are in-box from Windows 10, and the floor here is already 21H2.
  ≥ 12 GB free disk             | Checked and reported.
  Seven laboratory ports free   | Checked, and names the port and service that clash. A port held by RiskGate's own stack is not counted as a conflict.

--no-distribution on the WSL install is deliberate: Docker Desktop supplies its own WSL
images, and installing Ubuntu here would leave the user with a distribution they did not
ask for and a first-run account prompt that cannot be answered unattended.

Why Docker is fetched at run time rather than chained

WiX Burn verifies a remote payload against a hash fixed at build time. Docker Desktop
releases roughly monthly, so a pinned hash would start failing on machines that had done
nothing wrong. The Doctor is carried as a local, compressed payload instead and fetches the
current installer over TLS from Docker's own host when it runs -- no hash to rot.

The licence is accepted on the command line because the bundle's own licence page, which
the user has already accepted, states the dependency. That makes the acceptance informed
rather than assumed.

What happens when a prerequisite cannot be met

The prerequisite step is Vital="no". If Docker cannot be installed -- no network, or a
firmware setting only the user can change -- RiskGate still installs. The client runs
without Docker, reports the Policy Engine unreachable, re-checks every five seconds and
recovers on its own once Docker appears. A refused installation would leave the user with
nothing and no way to diagnose it.

The Doctor after installation

The same binary is installed beside the client and appears on the Start Menu as RiskGate --
check prerequisites, because the question "why has this stopped working?" arrives long
after the install: Docker gets uninstalled, a port gets taken, a disk fills up.

    RiskGate.Doctor            audit only; exit 0 when the machine is ready
    RiskGate.Doctor --fix      install and enable what is missing
    RiskGate.Doctor --quiet    one line per check, for the installer log

Exit codes are chosen so the bootstrapper can act on them: 0 ready, 1 something remains
that the tool cannot fix, 3010 fixed but Windows must restart.

It reports three states, not two. A check that could not be established says UNKNOWN, not
MISSING -- DISM answers nothing when run without administrator, and reporting an enabled
feature as missing would send the user to fix a problem that does not exist.

============================================================================================

The icon
--------

RiskGate.ico is generated by make-icon.py, committed beside it so the mark has a provenance
rather than appearing in the tree unexplained. Seven resolutions from 16 to 256 px; the
executable, its shortcuts, the Add/Remove Programs entry and the setup window all use it.

Regenerate only when it should change:

    cd installer
    docker run --rm -v "${PWD}:/w" -w /w python:3.12-slim `
      sh -c "pip install --quiet pillow && python make-icon.py"

============================================================================================

A note on the solution
----------------------

Both projects live in RiskGate.Installer.sln, in this folder, deliberately apart from the
applications in ..\software\RiskGate.sln. A packaging run takes three minutes and a build
of the software takes five seconds; keeping them in separate solutions means neither waits
for the other, and stage 1 of verify-all.ps1 measures the software rather than an MSI.

The separation is one-directional. The installer reads its payload out of the source tree
-- the published client, the laboratory, the configuration, the docs, the source archive --
and Directory.Build.props beside this file declares where that tree is, once, as
RiskGateRoot. Nothing in ..\software\ refers back here, so that folder still builds on its
own.
