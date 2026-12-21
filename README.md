<div align="center">

# 🛡️ vuln-engine

**Moteur de gestion de vulnérabilités custom : collecte CVE multi-sources, corrélation inventaire, alerting par host.**

[![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-in%20production-brightgreen)]()

</div>

---

## 🎯 Pourquoi ce projet

Dans un parc hétérogène Linux/Windows, savoir **en continu** quelles machines sont vulnérables à quelles CVE est critique. Les outils du marché existent, mais j'avais besoin de quelque chose :

- **Taillé pour mon inventaire OCS** — matching automatique, pas de config manuelle
- **Multi-sources** — ne pas dépendre d'une seule base CVE
- **Léger** — un seul conteneur, pas une usine à gaz
- **Transparent** — Python lisible, logs clairs, hackable

`vuln-engine` fait tourner tout ça, en production, depuis plusieurs mois chez mon alternance.

---

## 🏗️ Architecture

![Architecture vuln-engine](docs/vuln-engine-archi.png)

**Flux :**

1. **Scheduler APScheduler** déclenche les collecteurs en parallèle toutes les **30 min à 1h**
2. Les CVE sont normalisées, dédoublonnées, stockées
3. Toutes les **2h**, l'inventaire est pull depuis **OCSInventory-NG**
4. Le **matching engine** croise CVE ↔ machine (par logiciel, version, OS)
5. Les résultats sont poussés vers **DefectDojo** + système d'alerting

---

## 📡 Sources collectées

| Source | Fréquence | Contenu |
|---|---|---|
| **NVD Delta** | 30 min | Nouvelles CVE publiées par le NIST |
| **CISA KEV** | 1 h | Vulnérabilités activement exploitées |
| **Vendor RSS** | 1 h | Flux RSS éditeurs (patchs produits) |
| **Intersystems** | 1 h | Collecteur dédié à la stack Intersystems |

Les collecteurs sont **modulaires** : ajouter une source = créer un fichier dans `collectors/` qui expose une fonction `fetch() -> list[CVE]`.

---

## 🚀 Quickstart

### Prérequis

- Python 3.11+
- Une instance **OCSInventory-NG** accessible (ou le mode mock pour tester)
- Optionnel : **DefectDojo** pour le push des résultats

### Installation

```bash
git clone https://github.com/WilliWon-K/vuln-engine.git
cd vuln-engine
pip install -r requirements.txt
```

### Configuration

Crée un `.env` à la racine (voir `.env.example`) :

```env
OCS_API_URL=https://ocs.example.com/api
OCS_API_TOKEN=xxxxx

DEFECTDOJO_URL=https://defectdojo.example.com
DEFECTDOJO_TOKEN=xxxxx

ALERTING_WEBHOOK=https://hooks.example.com/alerts

LOG_LEVEL=INFO
```

### Lancement

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

API dispo sur :
- `http://localhost:8000/` — healthcheck
- `http://localhost:8000/docs` — **Swagger UI auto-généré**

---

## 🔌 API

Quelques endpoints utiles :

| Méthode | Route | Description |
|---|---|---|
| `GET` | `/health` | Statut du service |
| `GET` | `/cves` | Liste des CVE collectées (filtres : `source`, `severity`, `since`) |
| `GET` | `/hosts/{hostname}/cves` | CVE affectant un host donné |
| `POST` | `/force-scan` | Déclenche manuellement une collecte complète |
| `GET` | `/metrics` | Métriques internes (volumes, latence) |

Doc interactive : **`/docs`** une fois lancé.

---

## 🧩 Structure du code

```
vuln-engine/
├── main.py             # Point d'entrée FastAPI + lifecycle
├── config.py           # Config (Pydantic Settings)
├── models.py           # Modèles de données (CVE, Host, Match)
├── routes.py           # Endpoints REST
├── scheduler.py        # Jobs APScheduler (collecte + corrélation)
├── matching.py         # Logique de corrélation CVE ↔ host
├── alerting.py         # Push vers webhooks / DefectDojo
├── ocs_cache.py        # Cache inventaire OCS
├── bulk_import_hosts.py  # Import initial du parc
├── force_full_scan.py    # Script de scan ponctuel
├── rotate_token.sh       # Rotation des tokens API
└── collectors/
    ├── nvd_delta.py
    ├── cisa_kev.py
    ├── vendor_rss.py
    └── intersystems.py
```

---

## 🧪 Stack technique

- **FastAPI** — API REST + Swagger auto
- **Uvicorn** — serveur ASGI
- **APScheduler** — orchestration des jobs
- **HTTPX** — client HTTP async
- **Pydantic v2** — validation / modèles
- **Feedparser** — parsing des flux RSS

---

## 🛣️ Roadmap

- [ ] **Déploiement Docker Compose** (prochain commit)
- [ ] Support du format **CSAF 2.0** pour les sources éditeurs
- [ ] Scoring **EPSS** en complément du CVSS
- [ ] Webhook Slack / Teams pour l'alerting
- [ ] Mode **read-replica** pour la haute dispo
- [ ] Interface web minimaliste (sans DefectDojo)

---

## 📜 License

MIT — fais-en ce que tu veux, mais garde le crédit.

---

<div align="center">

**Développé par [William MOURZELAS](https://github.com/WilliWon-K)**
Alternant Cybersécurité @ Talan · Objectif : pentest & red team

</div>
