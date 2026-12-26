//! Settings' "Sign in on another server" card: a login for a custom Yggdrasil authentication
//! server (Drasl, Ely.by, any authlib-injector server) beside the Microsoft one. Three fields (the
//! server, the username, the password) and a button; the sign-in runs on a worker and comes back
//! as `Msg::ServerSignIn`. The password lives in its field until the sign-in ends and is never
//! stored: only the server's access token is kept, in the keychain (`account::yggdrasil`).

use super::*;
use crate::glass_ui::{self as ui, white};
use horizon_theme::glass::{ink, radius};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Field {
    Server,
    User,
    Password,
}

/// The card's state: its fields, which has focus, and whether a sign-in is running.
pub(super) struct ServerSignIn {
    server: line_edit::LineEdit,
    user: line_edit::LineEdit,
    password: line_edit::LineEdit,
    focus: [FocusHandle; 3],
    focused: [bool; 3],
    busy: bool,
    problem: Option<String>,
}

impl ServerSignIn {
    pub(super) fn new(cx: &mut Context<Launcher>) -> Self {
        Self {
            server: line_edit::LineEdit::new(String::new(), 256, 40),
            user: line_edit::LineEdit::new(String::new(), 128, 40),
            password: line_edit::LineEdit::new(String::new(), 256, 40),
            focus: [cx.focus_handle(), cx.focus_handle(), cx.focus_handle()],
            focused: [false; 3],
            busy: false,
            problem: None,
        }
    }

    /// Which fields have focus this frame (called from the render loop).
    pub(super) fn note_focus(&mut self, window: &Window) {
        for i in 0..3 {
            self.focused[i] = self.focus[i].is_focused(window);
        }
    }

    fn edit(&self, field: Field) -> &line_edit::LineEdit {
        match field {
            Field::Server => &self.server,
            Field::User => &self.user,
            Field::Password => &self.password,
        }
    }

    fn edit_mut(&mut self, field: Field) -> &mut line_edit::LineEdit {
        match field {
            Field::Server => &mut self.server,
            Field::User => &mut self.user,
            Field::Password => &mut self.password,
        }
    }

    /// A sign-in ended: well (the fields clear, the password with them) or with `problem`.
    pub(super) fn finished(&mut self, result: Result<String, String>) {
        self.busy = false;
        match result {
            Ok(_) => {
                self.server.set(String::new());
                self.user.set(String::new());
                self.password.set(String::new());
                self.problem = None;
            }
            Err(why) => self.problem = Some(why),
        }
    }
}

impl Launcher {
    /// Looks the server up and signs in, off the window's thread. The account is kept like a
    /// Microsoft one is: selected, its token in the keychain, its name in accounts.json.
    pub(crate) fn sign_in_on_server(&mut self, cx: &mut Context<Self>) {
        let card = &mut self.server_sign_in;
        if card.busy {
            return;
        }
        let address = card.server.text().trim().to_owned();
        let user = card.user.text().trim().to_owned();
        let password = card.password.text().to_owned();
        if address.is_empty() || user.is_empty() || password.is_empty() {
            card.problem =
                Some(tr("Type the server, your username and your password.").to_string());
            cx.notify();
            return;
        }
        card.busy = true;
        card.problem = None;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let result: Result<String, String> = (|| {
                let found = account::yggdrasil::discover(&address)?;
                let mut accounts = Accounts::load();
                let signed_in = account::add_server_account(
                    &mut accounts,
                    account::store(),
                    &found,
                    &user,
                    &password,
                    None,
                )?;
                accounts.save()?;
                Ok(format!("{} on {}", signed_in.name, found.name))
            })();
            let _ = tx.send(Msg::ServerSignIn(result));
        });
        cx.notify();
    }

    /// One of the card's fields, in the look of the Proxy setting's: its box, caret and keys.
    fn server_field(
        &self,
        field: Field,
        id: &'static str,
        placeholder: &'static str,
        mask: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let t = self.theme;
        let card = &self.server_sign_in;
        let index = field as usize;
        let focused = card.focused[index];
        let el = div()
            .id(id)
            .track_focus(&card.focus[index])
            .child(crate::pad_nav::field(&card.focus[index]))
            .flex()
            .items_center()
            .overflow_hidden()
            .cursor_text()
            .child(line_edit::content(
                card.edit(field),
                &t,
                focused,
                false,
                mask,
                placeholder,
            ))
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                window.focus(&this.server_sign_in.focus[index], cx);
                cx.notify();
            }))
            .on_key_down(cx.listener(move |this, ev: &KeyDownEvent, window, cx| {
                match line_edit::handle(this.server_sign_in.edit_mut(field), ev, cx) {
                    line_edit::Key::Pass => return,
                    line_edit::Key::Escape => window.blur(cx),
                    // Enter goes on to the next field, and signs in from the last.
                    line_edit::Key::Enter => match field {
                        Field::Server => window.focus(&this.server_sign_in.focus[1], cx),
                        Field::User => window.focus(&this.server_sign_in.focus[2], cx),
                        Field::Password => this.sign_in_on_server(cx),
                    },
                    _ => {}
                }
                cx.stop_propagation();
                cx.notify();
            }));
        // The look of every other wide field in the launcher: 44 px, rounded, white at 7 %.
        ui::wide_field(
            line_edit::mouse(el, cx, move |this| this.server_sign_in.edit_mut(field)),
            focused,
        )
    }

    /// The card under the Microsoft one.
    pub(super) fn glass_server_card(&mut self, cx: &mut Context<Self>) -> Div {
        let t = self.theme;
        let busy = self.server_sign_in.busy;
        let problem = self.server_sign_in.problem.clone();
        let server = self.server_field(
            Field::Server,
            "server-address",
            "Server address, like https://drasl.example.com or ely.by",
            false,
            cx,
        );
        let user = self.server_field(
            Field::User,
            "server-user",
            "Username or email",
            false,
            cx,
        );
        let password = self.server_field(Field::Password, "server-password", "Password", true, cx);
        let label = if busy {
            tr("Signing in…")
        } else {
            tr("Sign in on this server")
        };
        let button = keyboard(
            div()
                .id("server-sign-in")
                .flex()
                .items_center()
                .justify_center()
                .h(px(44.))
                .w_full()
                .mt(px(16.))
                .rounded(px(radius::ROW))
                .bg(white(0.12))
                .when(busy, |d| d.opacity(0.6))
                .cursor_pointer()
                .hover(|s| s.opacity(0.9))
                .font_family(horizon_theme::glass::FONT)
                .text_size(px(15.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(white(ink::FULL))
                .child(label),
            &t,
        )
        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
            this.sign_in_on_server(cx);
        }));
        div()
            .flex()
            .flex_col()
            .rounded(px(16.))
            .bg(white(0.045))
            .p(px(24.))
            .child(
                div()
                    .font_family(horizon_theme::glass::DISPLAY_FONT)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(22.))
                    .line_height(px(27.5))
                    .text_color(white(ink::FULL))
                    .child(tr("Sign in on another server")),
            )
            .child(
                ui::text(14., FontWeight::NORMAL, 0.65)
                    .mt(px(8.))
                    .line_height(px(21.7))
                    .child(tr(
                        "Drasl, Ely.by or any authlib-injector server. No Microsoft account is \
                         needed. Type ely.by for Ely.by; if your account there has two-factor \
                         sign-in, add :code after the password.",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .mt(px(16.))
                    .child(server)
                    .child(user)
                    .child(password),
            )
            .children(problem.map(|why| {
                div()
                    .mt(px(12.))
                    .text_size(px(13.))
                    .text_color(t.danger)
                    .child(why)
            }))
            .child(button)
            .child(
                ui::text(12., FontWeight::NORMAL, 0.45)
                    .mt(px(12.))
                    .line_height(px(18.))
                    .child(tr(
                        "Horizon keeps only the server's sign-in token, never your password. \
                         Servers you join need the same authentication server.",
                    )),
            )
    }
}
