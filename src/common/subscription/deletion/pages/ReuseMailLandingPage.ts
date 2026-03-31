import { AccountDeletionPageState } from "../DeleteAccountDialogNew"
import m, { Children, Component, Vnode } from "mithril"
import { px } from "../../../gui/size"
import { TitleSection } from "../../../gui/TitleSection"
import { Icons } from "../../../gui/base/icons/Icons"

type Props = {
	data: AccountDeletionPageState
	goToMailTakeoverPage: () => void
	goToAccountDeletionPage: () => void
}

export class ReuseMailLandingPage implements Component<Props> {
	view({
		attrs: {
			data: { isFreeUser },
		},
	}: Vnode<Props>): Children {
		const defaultHeight = 666
		return m(
			".pt-16.pb-16",
			{
				style: {
					height: px(defaultHeight),
				},
			},
			m("", [
				m(TitleSection, {
					icon: Icons.ChatbubbleOutline,
					title: "Account Deletion",
					subTitle: "Do you want to take over your mail?",
				}),
				m(),
			]),
		)
	}
}
