#ifndef MAIN_H
#define MAIN_H

#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef struct
{
    int major;
    int minor;
    int micro;
    char release[3]; // a, b, rc, +
    int serial;
    int significantDigits;
} PythonVersion;

typedef struct
{
    unsigned int mode;
    PythonVersion *version;
} PythonVersionCondition;

#define PY_VER_ARBITRARY 0  // no-prefix
#define PY_VER_COMPATIBLE 1 // ~=
#define PY_VER_SMALLER 2    // <
#define PY_VER_SMALLER_EQ 3 // <=
#define PY_VER_BIGGER 4     // >
#define PY_VER_BIGGER_EQ 5  // >=

typedef struct
{
    wchar_t curPath[MAX_PATH + 1];
    wchar_t pythonPath[MAX_PATH + 1];
    char *args;
    PythonVersionCondition *pyVersions[127];
    int pyVersionCount;
    wchar_t *environs[127];
    int environCount;
} PyAppData;

#endif