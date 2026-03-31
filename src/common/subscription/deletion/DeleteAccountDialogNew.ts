import { MultiPageDialog } from "../../gui/dialogs/MultiPageDialog"
import { ReuseMailLandingPage } from "./pages/ReuseMailLandingPage"
import m from "mithril"
import { LoginController } from "../../api/main/LoginController"
import { MailTakeoverPage } from "./pages/MailTakeoverPage"
import { AccountDeletionPage } from "./pages/AccountDeletionPage"
import { AccountDeletionErrorPage } from "./pages/AccountDeletionErrorPage"
import { AccountDeletionSuccessPage } from "./pages/AccountDeletionSuccessPage"
import { ButtonAttrs, ButtonType } from "../../gui/base/Button"

enum AccountDeletionPages {
	REUSE_MAIL_PAGE = "REUSE_MAIL_PAGE",
	MAIL_TAKEOVER_PAGE = "MAIL_TAKEOVER_PAGE",
	DELETION_PAGE = "DELETION_PAGE",
	SUCCESS = "SUCCESS",
	ERROR = "ERROR",
}

export interface AccountDeletionPageState {
	isFreeUser: boolean
}

export async function showAccountDeletionDialog(logins: LoginController) {
	const data: AccountDeletionPageState = {
		isFreeUser: logins.getUserController().isFreeAccount(),
	}

	const multiPageDialog = new MultiPageDialog<AccountDeletionPages>(AccountDeletionPages.REUSE_MAIL_PAGE, (dialog, navigateToPage, goBack) => ({
		[AccountDeletionPages.REUSE_MAIL_PAGE]: {
			content: m(ReuseMailLandingPage, {
				data,
				goToMailTakeoverPage: () => {
					navigateToPage(AccountDeletionPages.MAIL_TAKEOVER_PAGE)
				},
				goToAccountDeletionPage: () => {
					navigateToPage(AccountDeletionPages.DELETION_PAGE)
				},
			}),
			rightAction: {
				type: ButtonType.Secondary,
				click: () => {
					dialog.close()
				},
				label: "close_alt",
				title: "close_alt",
			},
		},
		[AccountDeletionPages.MAIL_TAKEOVER_PAGE]: {
			content: m(MailTakeoverPage, {
				data,
				goToAccountDeletionPage: () => {
					navigateToPage(AccountDeletionPages.DELETION_PAGE)
				},
			}),
			rightAction: {
				type: ButtonType.Secondary,
				click: () => {
					dialog.close()
				},
				label: "close_alt",
				title: "close_alt",
			},
		},
		[AccountDeletionPages.DELETION_PAGE]: {
			content: m(AccountDeletionPage, {
				data,
				goToAccountDeletionResultPage: () => {
					navigateToPage(AccountDeletionPages.SUCCESS)
				},
			}),
			rightAction: {
				type: ButtonType.Secondary,
				click: () => {
					dialog.close()
				},
				label: "close_alt",
				title: "close_alt",
			},
		},
		[AccountDeletionPages.SUCCESS]: {
			content: m(AccountDeletionSuccessPage, {
				data,
			}),
			rightAction: {
				type: ButtonType.Secondary,
				click: () => {
					dialog.close()
				},
				label: "close_alt",
				title: "close_alt",
			},
		},
		[AccountDeletionPages.ERROR]: {
			content: m(AccountDeletionErrorPage, {
				data,
			}),
			rightAction: renderRightButton(() => {
				dialog.close()
			}),
		},
	}))
	function renderRightButton(onclick: () => void): ButtonAttrs {
		return {
			type: ButtonType.Secondary,
			click: onclick,
			label: "close_alt",
			title: "close_alt",
		}
	}
}
