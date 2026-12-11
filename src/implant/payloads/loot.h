/*
 * loot.h — Localisation et exfiltration de fichiers sensibles
 *
 * MITRE ATT&CK :
 *   T1005 — Data from Local System
 *   T1555 — Credentials from Password Stores
 */

#ifndef LOOT_H
#define LOOT_H

/*
 * Scanne les emplacements connus de credentials et fichiers sensibles
 * sur la cible Windows. Retourne un rapport texte (malloc).
 * L'appelant doit free() le resultat.
 */
char *loot_scan(void);

/*
 * Lit un fichier en memoire pour exfiltration via le canal TLS.
 * Retourne les octets bruts (malloc), met la taille dans *out_size.
 * Max 16 Mo. En cas d'erreur, retourne NULL et *out_msg pointe
 * vers un message statique.
 */
unsigned char *loot_exfil(const char *path, long *out_size,
                          const char **out_msg);

#endif /* LOOT_H */
