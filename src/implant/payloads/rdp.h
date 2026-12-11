/*
 * rdp.h — Activation / désactivation du service Remote Desktop
 *
 * MITRE ATT&CK :
 *   T1021.001 — Remote Services: Remote Desktop Protocol
 */

#ifndef RDP_H
#define RDP_H

/* Active le RDP : registry + service + firewall.
 * Retourne un rapport texte (malloc). L'appelant doit free(). */
char *rdp_enable(void);

/* Désactive le RDP : registry + service + firewall.
 * Retourne un rapport texte (malloc). L'appelant doit free(). */
char *rdp_disable(void);

/* Vérifie l'état courant du RDP (registry + service).
 * Retourne un rapport texte (malloc). L'appelant doit free(). */
char *rdp_status(void);

#endif /* RDP_H */
