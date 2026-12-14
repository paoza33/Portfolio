---
title: "Lab de simulation d'attaques et de détection"
date: 2026-12-14
side: "blue"
tags: ["homelab", "splunk", "active-directory", "sysmon", "auditd"]
summary: "Un lab isolé sur deux machines physiques pour jouer les deux rôles de bout en bout : reproduire une faille récente côté attaquant, puis reconstruire la chaîne d'attaque dans Splunk côté SOC. Les choix d'architecture et leurs compromis."
draft: false
---

## Pourquoi ce lab

Mon profil est double, offensif et défensif, et ce lab me permet de jouer les deux rôles de bout en bout : reproduire une faille récente côté attaquant, puis l'analyser côté SOC.

L'objectif n'était pas de monter l'infrastructure la plus grosse possible, mais la plus **pertinente** pour travailler les fondamentaux : le cheminement d'un paquet, la différence entre antivirus et EDR, la collecte de logs multi-sources, et la reconstruction d'une chaîne d'attaque dans un SIEM.

Chaque choix d'architecture est un compromis assumé. C'est ce que je détaille ici, parce que le raisonnement derrière le lab vaut autant que le lab lui-même.

---

## Vue d'ensemble

![Schéma du lab](/images/lab_simulation.drawio.png)

Le lab est un réseau isolé en `192.168.76.0/24`, réparti sur deux machines physiques. Toutes les VM tournent sous VMware Workstation Pro, installé sur les deux hôtes, la tour sous Windows 11 et le portable sous Debian 13. C'est un hyperviseur de type 2, qui tourne au-dessus du système existant, et c'est pour cela que je n'ai pas choisi Proxmox : en type 1, il aurait pris une machine entière pour lui seul.

| VM | IP | Rôle | OS |
|---|---|---|---|
| DC01 | .10 | Contrôleur de domaine, AD DS, DNS | Windows Server 2022 |
| CLIENT01 | .20 | Poste client joint au domaine | Windows 11 |
| web01 | .30 | Serveur web vulnérable (DVWA) | Debian 13 |
| Splunk | .40 | SIEM, collecte et analyse | Debian 13 |
| Kali | .50 | Machine attaquante | Kali Linux |

Ma **tour** héberge les quatre premières VM. Mon **portable** héberge la Kali, ce qui me permet de travailler depuis le portable pendant que le lab tourne sur la tour.

---

## Mes choix d'architecture

Chaque décision répond à une contrainte ou à un objectif pédagogique précis.

### Un sous-réseau plat, sans pare-feu

C'est un choix volontaire, pas un oubli. Le but de ce lab est de réviser les **fondamentaux** : comment un paquet circule, ce qu'un antivirus voit ou ne voit pas, comment une attaque se traduit dans les logs d'un hôte. Un pare-feu aurait ajouté une couche de configuration réseau, et qui aurait masqué le trafic brut que je voulais justement observer.

Le réseau plat garde le focus sur la **détection côté hôte** et sur la chaîne d'attaque elle-même. Cela dit, l'architecture est prête à accueillir un pare-feu si une faille le justifie, par exemple pour étudier le filtrage de flux sortant face à un reverse shell, l'évasion de règles, ou une vulnérabilité propre à un équipement réseau. Le pare-feu deviendrait alors un sujet d'étude à part entière, pas un décor.

### Un serveur web tout-en-un

Sur web01, le frontend, le backend et la base de données MariaDB tournent sur la **même VM**. C'est d'abord une économie de ressources : la VM tourne avec 1,5 Go de RAM, ce qui me laisse de la marge pour les autres machines sur une tour partagée.

L'absence de séparation entre ces couches n'affecte pas l'objectif de détection, puisque ce qui m'intéresse ici est la compromission du serveur web et sa remontée dans le SIEM, pas l'isolation applicative.

### Une répartition tour et portable

La répartition suit une contrainte matérielle assumée. Les VM gourmandes et persistantes (le domaine, le SIEM, les cibles) vivent sur la tour. La Kali vit sur le portable. Les deux hôtes sont reliés pour former le réseau du lab, ce qui donne un environnement complet sans surcharger une seule machine.

### Des disques dynamiques et des snapshots

J'ai utilisé des disques **dynamiques**, qui n'occupent que l'espace réellement utilisé. Chaque victime a un snapshot « état sain » auquel je reviens après chaque attaque, pour repartir d'une machine propre. Les snapshots inutiles sont supprimés, parce qu'ils empêchent d'agrandir un disque et grignotent la place.

### Une isolation physique par câble direct

Ce lab héberge des machines **volontairement vulnérables**, jamais exposées. Pendant les installations, les VM sont en NAT pour accéder à Internet et télécharger ce qu'il faut. Une fois tout en place, je bascule le lab sur un sous-réseau **isolé**, en bridge et non en host-only puisque le lab s'étend sur deux hôtes, relié par un câble Ethernet direct entre la tour et le portable, avec les IP des cartes physiques désactivées. La box n'est jamais connectée quand le lab est actif.

### Un Splunk séparé, jamais restauré

Le SIEM est sur sa propre VM, et je ne restaure jamais son snapshot, pour que les preuves survivent à la compromission. Quand je réinitialise une victime après une attaque, les logs de cette attaque restent dans Splunk.

---

## La stack de détection

La collecte est pensée en couches, parce qu'aucune source seule ne suffit à reconstruire une attaque.

| Source | Ce qu'elle apporte |
|---|---|
| Sysmon (config SwiftOnSecurity) | Création de processus, connexions réseau, détails fins côté Windows (Microsoft-Windows-Sysmon/Operational) |
| GPO d'audit | Événement 4688 avec ligne de commande, 4104 pour les blocs de script PowerShell, 4769 pour les tickets Kerberos |
| auditd (web01) | Exécutions, appels système, via les clés www_exec, root_cmd, root_noauid et af_alg |
| tcpdump | Capture réseau, pour le trafic que les logs applicatifs ne voient pas, comme un reverse shell |
| Universal Forwarders | Remontée centralisée vers Splunk, dans les index windows, sysmon et linux |

Le domaine Active Directory est volontairement configuré avec une faiblesse réaliste, un compte de service porteur d'un SPN, pour pouvoir étudier des attaques comme le Kerberoasting.

L'intérêt de cette approche en couches se vérifie à l'usage : les journaux web montrent l'injection mais pas le reverse shell, la capture réseau montre le reverse shell mais pas l'élévation, et auditd montre le système mais a ses propres angles morts. C'est le croisement des trois qui reconstitue la chaîne complète.

---

## Ce que le lab permet

Le lab me sert à simuler des attaques récentes et réelles, puis à mener l'investigation côté défense.

J'y ai notamment reproduit et analysé une chaîne complète combinant **PHP2Shell** (CVE-2026-109618 et CVE-2026-109619, une RCE pré-authentifiée dans PHP) pour l'accès initial, puis **Copy Fail** (CVE-2026-31431, une élévation de privilèges noyau) pour passer root. L'analyse part d'une seule alerte et reconstruit toute l'attaque dans Splunk, du web au système. Vous pouvez retrouver le writeup [ici](https://portfolio-mkadri.vercel.app/writeups/php2shell_copyfail/).

---

## Limites assumées et évolutions possibles

Un bon lab, c'est aussi connaître ses limites.

- **Pas de pare-feu** pour l'instant, par choix de périmètre. Un pfSense viendrait si je veux travailler la détection réseau et le filtrage de flux.
- **Pas d'EDR**, seulement l'antivirus par défaut. Ajouter un EDR me permettrait de comparer concrètement ce que l'un voit et l'autre pas.
- **Peu d'hôtes**, ce qui limite l'étude du mouvement latéral. Ajouter un ou deux postes enrichirait les scénarios Active Directory.

---

## Conclusion

Ce lab n'est pas une fin en soi, c'est un terrain d'entraînement que je fais évoluer. Il me permet de couvrir toute la chaîne, de l'attaque à la détection, en passant par la forensique.

Chaque brique répond à un compromis réfléchi entre ressources et objectif pédagogique. Savoir pourquoi on a fait un choix, et quand il faudrait en changer, c'est ce que j'ai cherché à appliquer.