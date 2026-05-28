#pragma comment(lib, "advapi32")

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>

#include <Windows.h>
#include <wincred.h>


bool describe(PCREDENTIALW cred)
{
    fprintf(stderr, "Flags: %lu", cred->Flags);
    if (cred->Flags & CRED_FLAGS_PROMPT_NOW) fprintf(stderr, " CRED_FLAGS_PROMPT_NOW");
    if (cred->Flags & CRED_FLAGS_USERNAME_TARGET) fprintf(stderr, " CRED_FLAGS_USERNAME_TARGET");
    fprintf(stderr, "\n");

    const char *types[] = {
        "zero",
        "CRED_TYPE_GENERIC",
        "CRED_TYPE_DOMAIN_PASSWORD",
        "CRED_TYPE_DOMAIN_CERTIFICATE",
        "CRED_TYPE_DOMAIN_VISIBLE_PASSWORD",
        "CRED_TYPE_GENERIC_CERTIFICATE",
        "CRED_TYPE_DOMAIN_EXTENDED"
    };

    fprintf(stderr, "Type: %lu", cred->Type);
    if (cred->Type < CRED_TYPE_MAXIMUM) fprintf(stderr, ": %s", types[cred->Type]);
    fprintf(stderr, "\n");

    SYSTEMTIME st = {0};
    bool success = FileTimeToSystemTime(&cred->LastWritten, &st);
    if (!success) return false;

    fprintf(stderr, "TargetName: %ls\n"
           "Comment: %ls\n"
           "LastWritten: %u/%u/%u %u:%u:%u\n"
           "CredentialBlobSize: %lu\n",
           cred->TargetName,
           cred->Comment,
           st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond,
           cred->CredentialBlobSize
    );

    const char *persists[] = {
        "zero",
        "CRED_PERSIST_SESSION",
        "CRED_PERSIST_LOCAL_MACHINE",
        "CRED_PERSIST_ENTERPRISE"
    };

    fprintf(stderr, "Persist: %lu: %s\n", cred->Persist, persists[cred->Persist]);

    fprintf(stderr, "AttrCount: %lu\n", cred->AttributeCount);
    if (cred->AttributeCount) {
        fprintf(stderr, "Attributes:\n"
               "    Keyword: %ls\n"
               "    Flags: %lu\n"
               "    ValueSize: %lu\n"
               "    Value: %.*s\n",
               cred->Attributes->Keyword,
               cred->Attributes->Flags,
               cred->Attributes->ValueSize,
               (int)cred->Attributes->ValueSize,
               cred->Attributes->Value
        );
    }

    fprintf(stderr, "TargetAlias: %ls\n"
           "UserName: %ls\n"
           "\n",
           cred->TargetAlias,
           cred->UserName
    );

    return true;
}


void print_usage(void)
{
    fprintf(stderr,
            "Usage: readkey <name> [-d]\n"
            "\t-d: dump credential info about `name` to stderr\n"
    );
}


int wmain(int argc, wchar_t **argv)
{
    if (argc < 2) {
        print_usage();
        return -1;
    }

    wchar_t *target = argv[1];

    bool desc = false;
    if (argc >= 3) {
        if (wcscmp(argv[2], L"-d") == 0) {
            desc = true;
        } else {
            fprintf(stderr, "unknown option %ls\n", argv[2]);
            print_usage();
            return -1;
        }
    }

    if (argc > 3) {
        fprintf(stderr, "Ignoring args from %ls onward\n", argv[3]);
    }

    PCREDENTIALW cred;
    if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &cred)) {
        fprintf(stderr, "Generic credential with name `%ls` not found\n", target);
        return -1;
    }

    if (desc)
        if (!describe(cred))
            fprintf(stderr,
                    "Could not describe cred for %ls\n", target);

    // Just cast to int bc CRED_MAX < INT_MAX.
    int size = (int)(cred->CredentialBlobSize / sizeof(wchar_t));
    int w = printf("%.*ls", size, (wchar_t *)cred->CredentialBlob);

    CredFree(cred);

    return size - w;
}
