#ifndef LOOT_H
#define LOOT_H

/*
** loot.h — Module d'extraction de credentials (MITRE T1555, T1552)
**
** Extrait les credentials stockés sur la cible :
** - Windows Credential Manager (T1555.004)
** - Mots de passe Wi-Fi sauvegardés (T1552)
**
** Chaque fonction retourne une chaîne allouée (malloc) terminée
** par '\0', à libérer par l'appelant via free().
*/

#define LOOT_BUFFER_SIZE 65536

/* Dump du Windows Credential Manager (T1555.004) */
char *loot_credentials(void);

/* Extraction des mots de passe Wi-Fi sauvegardés (T1552) */
char *loot_wifi(void);

#endif /* !LOOT_H */
