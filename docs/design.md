# Gocker — Architecture et conception

> Runtime de conteneurs écrit en Go, sans Docker, runc ni containerd.
> Découpage en phases : voir [roadmap.md](roadmap.md).

## 1. Vue d'ensemble

Gocker télécharge une image depuis Docker Hub et la lance isolée, avec des limites CPU et
mémoire et son propre réseau. Environ 5 000 à 8 000 lignes de Go.

**Idée clé : un conteneur n'est pas une machine virtuelle.** Une VM émule un matériel complet
et démarre son propre noyau. Un conteneur est un processus Linux ordinaire, sur le même noyau
que l'hôte, à qui le noyau montre une vue restreinte du système. Trois mécanismes font tout :

- **Namespaces** : ce que le processus voit (PID, hostname, montages, réseau).
- **cgroups v2** : ce que le processus peut consommer (mémoire, CPU, nombre de processus).
- **Racine de fichiers + OverlayFS** : quels fichiers il voit, avec une couche inscriptible
  propre à chaque conteneur.

Gocker ne fait qu'enchaîner ces appels système dans le bon ordre — exactement le rôle de runc,
le runtime bas niveau qui tourne sous Docker et Kubernetes.

### Périmètre

- Commandes : `pull`, `images`, `run` (avant-plan et détaché `-d`), `ps`, `logs`, `exec`, `stop`, `rm`.
- Options de `run` : `-m`, `--cpus`, `--pids-limit`, `-p`, `-v`, `-e`, `-it`, `--name`, `--hostname`.
- Bonus : rootless (user namespaces), seccomp, daemon avec API REST, `build` (sous-ensemble de Dockerfile).
- Hors périmètre : orchestration multi-machines, Windows/macOS, compatibilité complète avec l'API Docker.

### Environnement

- Linux obligatoire, avec cgroups v2 (défaut sur Ubuntu 22.04+). Sous Windows, une VM Ubuntu
  jetable (VirtualBox, Multipass) avec snapshots : une erreur de propagation des montages peut
  perturber l'hôte.
- Go récent (voir `go.mod`). Exécution en root (sudo), sauf mode rootless.

## 2. Architecture globale

**Pas de daemon, comme Podman.** Chaque commande est un processus court ; un petit processus
« shim » par conteneur reste en vie pour le surveiller.

La CLI appelle l'engine ; l'engine prépare l'image, le réseau et l'état sur disque, puis lance un
shim qui crée le conteneur. Dans le conteneur, `init` configure l'isolation et se remplace par le
programme demandé.

### Les quatre couches

1. **CLI** (`cmd/gocker`, `internal/cli`) : lit les arguments avec cobra, valide, affiche.
   Aucune logique système ici.
2. **Engine** (`internal/...`) : logique métier en paquets indépendants derrière des interfaces Go
   (ImageStore, NetworkManager, CgroupManager), testables avec des faux objets.
3. **Shim** : un processus par conteneur, détaché du terminal (setsid). Envoie la sortie dans un
   fichier de logs, attend la fin avec `wait()`, enregistre le code de sortie et nettoie.
4. **init** : le même binaire, relancé via `/proc/self/exe init <id>`, déjà dans les nouveaux
   namespaces. Configure l'intérieur du conteneur puis fait `execve` du programme demandé, qui
   devient le PID 1.

### Pourquoi relancer le même binaire (« re-exec »)

Le runtime Go lance plusieurs threads dès le démarrage et déplace les goroutines entre eux. Or
certains appels ne s'appliquent qu'au thread appelant, et d'autres exigent un processus
mono-thread (`setns` dans un mount namespace, création d'un user namespace).

Solution (runc) : le parent demande au noyau de créer l'enfant directement dans les nouveaux
namespaces (`Cloneflags`), et l'enfant ré-exécute le même binaire avec l'argument `init`. Le code
de configuration tourne donc au tout début d'un processus neuf, déjà isolé.

### Structure du dépôt

```
gocker/
├── cmd/gocker/main.go   # point d'entrée : "init" ou sous-commandes cobra
├── internal/
│   ├── types/        # types partagés (ContainerConfig, ContainerState, Image...)
│   ├── paths/        # chemins sur disque (/var/lib/gocker, cgroup, bridge)
│   ├── cli/          # run, ps, exec, stop, rm, logs, pull, images
│   ├── container/    # store sur disque : config.json, state.json, IDs, noms
│   ├── shim/         # processus moniteur, un par conteneur
│   ├── runtime/      # lancement : re-exec, Cloneflags, pipes de synchro
│   ├── initproc/     # code exécuté DANS le conteneur, avant execve
│   ├── nsenter/      # entrée dans un conteneur existant (cgo, pour exec)
│   ├── cgroups/      # cgroups v2 : création, limites, stats, kill
│   ├── rootfs/       # pivot_root, /proc, /dev, chemins masqués
│   ├── storage/      # store de couches par digest + OverlayFS
│   ├── image/        # client registry v2, index, manifest, config
│   ├── network/      # bridge, veth, IPAM, règles iptables
│   ├── security/     # capabilities, no_new_privs, seccomp
│   └── lock/         # verrous flock pour l'accès concurrent
├── test/integration/ # tests en root (VM ou CI), build tag "integration"
└── docs/             # design.md, roadmap.md
```

### Organisation sur disque

```
/var/lib/gocker/                  # surchargeable par la variable GOCKER_ROOT
├── images/<nom>/<tag>            # pointe vers le digest du manifest
├── blobs/sha256/<digest>         # manifests, configs, couches compressées
├── layers/sha256/<diffid>/       # couches extraites (lowerdir, lecture seule)
├── containers/<id>/
│   ├── config.json               # ce qui a été demandé (image, cmd, limites)
│   ├── state.json                # état courant (statut, PID, IP, code de sortie)
│   ├── lock                      # flock pour les écritures de state.json
│   ├── container.log             # sortie du conteneur
│   └── upper/ work/ merged/      # couche inscriptible OverlayFS
└── network/ipam.json             # adresses IP allouées
```

## 3. Composants détaillés

### 3.1 Namespaces : ce que le conteneur voit

| Namespace | Flag | Isole | Effet dans Gocker |
|---|---|---|---|
| PID | `CLONE_NEWPID` | numéros de processus | le programme est PID 1 et ne voit pas l'hôte |
| Mount | `CLONE_NEWNS` | points de montage | racine et `/proc` propres |
| UTS | `CLONE_NEWUTS` | hostname | option `--hostname` |
| IPC | `CLONE_NEWIPC` | mémoire partagée, files de messages | pas de fuite IPC vers l'hôte |
| Network | `CLONE_NEWNET` | interfaces, routes, pare-feu | un `eth0` propre |
| Cgroup | `CLONE_NEWCGROUP` | vue de `/sys/fs/cgroup` | cache la hiérarchie de l'hôte |
| User (bonus) | `CLONE_NEWUSER` | UID et GID | root dedans = utilisateur normal dehors |

```go
cmd := exec.Command("/proc/self/exe", "init", c.ID)
cmd.SysProcAttr = &syscall.SysProcAttr{
    Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWNS |
        syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC |
        syscall.CLONE_NEWNET | syscall.CLONE_NEWCGROUP,
    UseCgroupFD: true,        // Go >= 1.20 : l'enfant naît déjà dans son cgroup
    CgroupFD:    cgroupDirFD, // fd ouvert sur /sys/fs/cgroup/gocker/<id>
}
cmd.ExtraFiles = []*os.File{syncRead, errWrite} // fd 3 et 4 dans l'enfant
```

**Piège : entrer dans un conteneur existant (`exec`).** Il faut `setns()` sur chaque
`/proc/<pid>/ns/*`, mais `setns` dans un mount namespace échoue dans un processus multi-thread,
donc dans tout programme Go déjà démarré. runc règle ça avec un constructeur C (cgo,
`__attribute__((constructor))`) qui s'exécute avant le runtime Go.

Gocker reste en Go pur (phase 5) : le blocage vient du partage du contexte de fichiers
(CLONE_FS) entre threads. Une goroutine verrouillée sur son thread (`runtime.LockOSThread`)
fait `unshare(CLONE_FS)`, puis `setns` dans chaque namespace (mount en dernier), et lance
depuis ce thread un assistant `gocker exec-init` : il naît dans tous les namespaces du
conteneur, applique utilisateur et sécurité, puis `execve`. Le thread « contaminé » n'est
jamais réutilisé (la goroutine se termine verrouillée).

### 3.2 Racine de fichiers : ce que le conteneur peut lire

Dans init, avant de lancer le programme :

1. `mount("", "/", "", MS_REC|MS_PRIVATE)` : les montages du conteneur ne se propagent plus vers
   l'hôte. **C'est l'oubli qui « casse » l'hôte.**
2. Bind-monter la nouvelle racine sur elle-même : `pivot_root` exige un point de montage.
3. `pivot_root(new, new/.oldroot)` puis `chdir("/")`.
4. Monter `/proc` (type proc : seulement les PID du namespace), `/dev` (tmpfs avec null, zero,
   random, urandom, tty, full, plus `/dev/pts` et `/dev/shm`) et `/sys` en lecture seule.
5. `umount2("/.oldroot", MNT_DETACH)` puis supprimer le dossier.

**Pourquoi `pivot_root` et pas `chroot`** : avec chroot, l'ancienne racine reste montée et un
processus avec `CAP_SYS_CHROOT` peut en sortir. `pivot_root` change réellement la racine du mount
namespace, et l'ancienne est démontée.

### 3.3 OverlayFS et stockage des couches

```
mount -t overlay overlay \
  -o lowerdir=<couche3>:<couche2>:<couche1>,upperdir=upper,workdir=work merged
```

- Dans `lowerdir`, la couche la plus à gauche est celle du dessus.
- Copy-on-write : modifier un fichier d'une couche basse le copie d'abord dans `upper/`.
- Store par contenu : chaque couche est rangée sous son digest sha256 et partagée entre images.

**Piège 1, les whiteouts.** `.wh.<nom>` dans le tar → périphérique caractère 0/0 nommé `<nom>`
(mknod). `.wh..wh..opq` → xattr `trusted.overlay.opaque=y` sur le dossier.

**Piège 2, la traversée de chemins.** `../../etc/passwd` ou lien symbolique absolu : résoudre
chaque chemin dans le dossier de la couche avec `github.com/cyphar/filepath-securejoin`.

### 3.4 Images : client de registry OCI

Séquence de `gocker pull alpine:3.20` :

1. Normaliser : `alpine` → `docker.io/library/alpine:latest`.
2. Jeton : `GET https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull`.
3. Manifest : `GET https://registry-1.docker.io/v2/library/alpine/manifests/3.20` avec
   `Authorization: Bearer <jeton>` et `Accept` listant :
   `application/vnd.oci.image.index.v1+json`, `application/vnd.oci.image.manifest.v1+json`,
   `application/vnd.docker.distribution.manifest.list.v2+json`,
   `application/vnd.docker.distribution.manifest.v2+json`.
4. Index multi-arch : choisir `linux/amd64` (ou `linux/arm64`) et lire son manifest.
5. Config (`/v2/<repo>/blobs/<digest>`) : Env, Entrypoint, Cmd, WorkingDir, User.
6. Chaque couche : vérifier le sha256 pendant le streaming (`io.TeeReader` vers `sha256.New()`),
   puis décompresser et extraire.

Téléchargement parallèle avec un errgroup limité (3 à la fois). Sauter les couches présentes.
Digest faux = blob rejeté et supprimé.

### 3.5 cgroups v2 : ce que le conteneur peut consommer

Hiérarchie : `/sys/fs/cgroup/gocker/<id>/`.

1. Une fois : créer `/sys/fs/cgroup/gocker` et écrire `+cpu +memory +pids` dans son
   `cgroup.subtree_control` (contrôleurs déjà actifs à la racine sous systemd).
2. Par conteneur : créer `gocker/<id>/` et écrire les limites.
3. Faire naître l'enfant dedans (`UseCgroupFD`), sinon il tourne un instant sans limite.

| Option | Fichier | Valeur |
|---|---|---|
| `-m 256m` | `memory.max` | `268435456` (et `0` dans `memory.swap.max`) |
| `--cpus 0.5` | `cpu.max` | `50000 100000` |
| `--pids-limit 64` | `pids.max` | `64` |
| pause (bonus) | `cgroup.freeze` | `1` |

- Stats : `memory.current`, `cpu.stat` (`usage_usec`), `memory.events` (`oom_kill` → « OOMKilled »).
- Suppression : `1` dans `cgroup.kill` (noyau 5.14+), attendre `populated 0` dans
  `cgroup.events`, puis `rmdir`.

### 3.6 Réseau : le mode bridge

Une fois, sur l'hôte : bridge `gocker0` en `10.88.0.1/16`, `net.ipv4.ip_forward=1` et :

```
iptables -t nat -A POSTROUTING -s 10.88.0.0/16 ! -o gocker0 -j MASQUERADE
```

Par conteneur :

1. IPAM : allouer une IP libre dans `ipam.json`, protégé par flock.
2. Paire veth : `veth<7 caractères de l'ID>` côté hôte (15 caractères max), rattaché au bridge.
3. Déplacer l'autre extrémité dans le netns de l'enfant (`/proc/<pid>/ns/net`), la renommer `eth0`.
4. Dans ce netns : `lo` actif, `eth0` actif avec son IP, route par défaut via `10.88.0.1`.
5. `-p 8080:80` : `iptables -t nat -A PREROUTING -p tcp --dport 8080 -j DNAT --to-destination 10.88.0.5:80`.
   Pour `localhost`, règle dans `OUTPUT` avec `route_localnet`, ou un proxy utilisateur.
6. `/etc/resolv.conf`, `/etc/hosts`, `/etc/hostname` par bind mount. Si l'hôte utilise
   `127.0.0.53` (systemd-resolved), mettre un DNS public.

Bibliothèques : `vishvananda/netlink`, `vishvananda/netns`, `coreos/go-iptables`.

### 3.7 Sécurité

- **Capabilities** : garder les 14 de Docker (CHOWN, DAC_OVERRIDE, FSETID, FOWNER, MKNOD, NET_RAW,
  SETGID, SETUID, SETFCAP, SETPCAP, NET_BIND_SERVICE, SYS_CHROOT, KILL, AUDIT_WRITE), retirer les
  autres des cinq ensembles (bounding, effective, permitted, inheritable, ambient) avant execve.
- **PR_SET_NO_NEW_PRIVS** : pas d'élévation via un binaire setuid.
- **Chemins masqués** : `/proc/kcore`, `/proc/keys`, `/proc/timer_list` recouverts par
  `/dev/null` ; `/proc/sys`, `/proc/sysrq-trigger`, `/proc/irq`, `/proc/bus` en lecture seule.
- **seccomp** (bonus) : filtre BPF refusant `kexec_load`, `reboot`, `mount`, `keyctl`, etc.
- **Rootless** (bonus) : user namespace (`0 1000 1`), cgroups délégués par systemd, slirp4netns/pasta.

### 3.8 État, signaux et logs

Cycle de vie : `created → running → (paused) → stopped → removed`.

```json
{
  "id": "3f9a1c2b7e10...",
  "name": "web",
  "status": "running",
  "pid": 48213,
  "shimPid": 48201,
  "ip": "10.88.0.5",
  "exitCode": null,
  "oomKilled": false
}
```

- **Concurrence** : chaque écriture de `state.json` passe par un flock sur `containers/<id>/lock`,
  dans un fichier temporaire suivi d'un `rename` atomique.
- **Réconciliation** : si `ps` trouve `running` mais le PID n'existe plus, il passe le conteneur
  en `stopped`.
- **stop** : SIGTERM au PID 1, puis SIGKILL après 10 s. Le noyau ne délivre au PID 1 d'un
  namespace que les signaux pour lesquels il a un handler (sauf SIGKILL/SIGSTOP depuis l'hôte).
- **Zombies** : avec `--init`, init reste PID 1, lance le programme en enfant, relaie les
  signaux et récolte les orphelins, comme tini.
- **Logs** : une ligne JSON par ligne de sortie (`{"stream":"stdout","time":...,"log":...}`),
  comme le pilote json-file de Docker. `logs -f` suit le fichier.
- **-it** : en avant-plan, la CLI joue le rôle du shim, alloue un pty (`creack/pty`) et passe le
  terminal en mode brut (`golang.org/x/term`).

## 4. Cycle de vie d'un conteneur

Exemple : `gocker run -d -m 256m --cpus 0.5 -p 8080:80 nginx`. Tout repose sur un pipe de
synchronisation : l'enfant est créé tôt mais ne lance le programme qu'une fois que le shim a fini
ce qui se fait depuis l'hôte.

1. **CLI** : résout l'image, écrit `config.json` et `state.json` (`created`), lance le shim
   détaché (setsid) avec un pipe de compte rendu.
2. **Shim** : crée le cgroup et ses limites, monte la racine OverlayFS.
3. **Shim** : crée init via `/proc/self/exe init <id>` avec `Cloneflags` et `CgroupFD`
   (fd 3 = pipe de synchro en lecture, fd 4 = pipe d'erreurs en écriture).
4. **init** : bloque sur la lecture du fd 3.
5. **Shim** : branche le réseau (veth dans le netns de l'enfant, IP, routes, iptables) et écrit
   les fichiers `/etc`.
6. **Shim** : passe `state.json` à `running`, puis écrit « go » sur le fd 3.
7. **init** : hostname, racine (`pivot_root`, `/proc`, `/dev`, volumes), sécurité.
8. **init** : `execve` du programme, qui devient PID 1. Le fd 4 (close-on-exec) est fermé par
   le noyau : le shim lit une fin de fichier = succès.
9. **Shim** : rend compte du succès à la CLI, qui affiche l'ID et se termine.
10. **Shim** : copie la sortie dans `container.log`, `wait()`, enregistre code de sortie et OOM,
    nettoie réseau, cgroup et montage.

Points délicats :

- **Pourquoi attendre (étape 4)** : la veth ne peut aller dans le netns de l'enfant qu'une fois
  l'enfant créé (il faut son PID), mais l'enfant ne doit pas lancer le programme avant d'avoir son
  réseau.
- **Si le shim échoue** : il ferme le pipe. L'enfant lit une fin de fichier au lieu de « go » et
  quitte : aucun conteneur à moitié configuré ne reste en vie.
- **Remonter les erreurs de l'enfant** : fd 4, close-on-exec. Si execve réussit, le noyau le ferme
  (EOF = succès) ; sinon l'enfant y écrit l'erreur. C'est le principe de `posix_spawn`.
- Après execve, le programme garde le PID 1, les namespaces et le cgroup ; il ne reste aucun code
  de Gocker dans le conteneur.
- **Avant-plan (sans `-d`)** : la CLI fait elle-même les étapes 2 à 8 et 10, sans se détacher ni
  rendre compte (pas d'étapes 1-bis et 9) ; la sortie va directement au terminal.
- Côté parent, fermer ses propres copies des extrémités passées à l'enfant juste après
  `cmd.Start()`, sinon on ne lit jamais de fin de fichier sur le pipe d'erreurs.

## 5. Plan d'implémentation

Les neuf étapes d'origine, regroupées en phases dans [roadmap.md](roadmap.md) :

1. Processus isolé — `run /bin/sh` avec UTS, PID, mount via re-exec. *Test : hostname isolé,
   `echo $$` affiche 1.*
2. Racine de fichiers — rootfs Alpine à la main, `pivot_root`, `/proc`, `/dev`. *Test : `ls /`
   montre Alpine ; `ps` ne montre que le conteneur.*
3. cgroups v2 — `-m`, `--cpus`, `--pids-limit`, `stats`. *Test : OOMKilled, fork bomb bloquée,
   CPU plafonné.*
4. État et cycle de vie — shim, `-d`, `ps`, `logs`, `stop`, `rm`, réconciliation. *Test : 20
   conteneurs, `kill -9` d'un shim, `ps` cohérent, `rm -f` nettoie.*
5. Images et OverlayFS. *Test : nginx, redis, python:3.12-slim ; deux conteneurs isolés.*
6. Réseau. *Test : `apk add curl`, `curl localhost:8080`, deux conteneurs se joignent.*
7. exec, volumes, variables, terminal. *Test : `exec -it web sh` ; un volume survit à `rm`.*
8. Sécurité. *Test : `mount`, `reboot`, `/proc/kcore` échouent même en root.*
9. Finitions — CI, benchmarks, README, démo asciinema.

## 6. Tests, benchmarks et présentation

- **Unitaires, sans root** : références d'image, choix de plateforme, whiteouts sur des tar
  générés, IPAM (aucun doublon sous 100 goroutines), parsing de `-m 256m` et `--cpus 1.5`.
- **Faux registry** : `httptest.Server` (401 → jeton, digest faux rejeté, reprise).
- **Intégration, en root** : `test/integration`, build tag `integration`, GitHub Actions.
- **Détection de fuites** : après chaque test, aucun montage, cgroup, veth, règle iptables ni IP.
- **Chaos** : `kill -9` du shim ou de la CLI, puis `rm -f` doit tout nettoyer.
- **Benchmarks** : chaque chiffre du README sort d'un script du dépôt (hyperfine, RSS du shim,
  débit de pull, densité).

Références : `namespaces(7)`, `pid_namespaces(7)`, `pivot_root(2)`, doc noyau cgroup v2 et
OverlayFS, spécifications OCI image-spec et distribution-spec, `runc/libcontainer/nsenter`.
