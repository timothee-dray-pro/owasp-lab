# 0010 — Recharts pour les graphiques

- **Statut :** accepté — 2026-12-15
- **Contexte :** un seul graphique est nécessaire : événements par minute, empilés par type.
- **Décision :** Recharts 3 (`BarChart` empilé dans un `ResponsiveContainer`), données préparées par une fonction pure (`src/chart.ts`, testée).
- **Justification :** composants React déclaratifs, typés, sans manipulation directe du DOM ; plus léger à intégrer que D3 (bas niveau) et que Chart.js (canvas impératif enveloppé).
- **Conséquences :** le bundle dépasse 500 ko (avertissement Vite, sans impact pour un outil interne) ; l'animation est désactivée (`isAnimationActive={false}`) pour que l'arrivée d'une alerte ne redessine pas tout le graphique et que les captures de démonstration soient nettes.
