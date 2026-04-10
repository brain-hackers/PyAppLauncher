#include "help.h"
#include "res/resource.h"

static LRESULT CALLBACK HelpDlgProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
	switch (msg) {
        case WM_CLOSE:
            EndDialog(hwnd, TRUE);
            return TRUE;
        case WM_COMMAND:
            if (LOWORD(wp) == IDOK) {
                EndDialog(hwnd, TRUE);
            }
	}
	return FALSE;
}

void showHelp(HINSTANCE hInst)
{
	DialogBox(hInst, MAKEINTRESOURCE(IDD_HELP_DLG), NULL, (DLGPROC)HelpDlgProc);
}
	
