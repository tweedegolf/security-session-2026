#![forbid(unsafe_code)]

use pam::authenticate;
use std::env;
use std::ffi::OsStr;
use sudo_cli::SudoOptions;
use sudo_common::{Context, Error};
use sudo_env::environment;
use sudo_log::auth_info;
use sudo_system::escape_os_str_lossy;
use sudoers::{Authorization, DirChange, Judgement, Policy, PreJudgementPolicy, Sudoers};

#[macro_use]
mod diagnostic;
mod pam;

fn parse_sudoers() -> Result<Sudoers, Error> {
    // TODO: move to global configuration
    let sudoers_path = "/etc/sudoers";

    let (sudoers, syntax_errors) =
        Sudoers::new(sudoers_path).map_err(|e| Error::Configuration(format!("{e}")))?;

    for sudoers::Error(pos, error) in syntax_errors {
        diagnostic!("{error}", sudoers_path @ pos);
    }

    Ok(sudoers)
}

/// parse suoers file and check permission to run the provided command given the context
fn check_sudoers(sudoers: &Sudoers, context: &Context) -> sudoers::Judgement {
    sudoers.check(
        &context.current_user,
        &context.hostname,
        sudoers::Request {
            user: &context.target_user,
            group: &context.target_group,
            command: &context.command.command,
            arguments: &context.command.arguments.join(" "),
        },
    )
}

/// Resolve the path to use and build a context object from the options
fn build_context(
    sudo_options: SudoOptions,
    sudoers: &impl PreJudgementPolicy,
) -> Result<Context, Error> {
    let env_path = env::var("PATH").unwrap_or_default();
    let path = sudoers.secure_path().unwrap_or(env_path);

    Context::build_from_options(sudo_options, path)
}

/// Change context values given a policy
fn apply_policy_to_context(context: &mut Context, policy: &Judgement) -> Result<(), Error> {
    // see if the chdir flag is permitted
    match policy.chdir() {
        DirChange::Any => {}
        DirChange::Strict(optdir) => {
            if context.chdir.is_some() {
                return Err(Error::auth("no permission")); // TODO better user error messages
            } else {
                context.chdir = optdir.map(std::path::PathBuf::from)
            }
        }
    }

    Ok(())
}

fn sudo_process() -> Result<std::process::ExitStatus, Error> {
    sudo_log::SudoLogger::new().into_global_logger();

    // parse cli options
    let sudo_options = SudoOptions::parse();

    // parse sudoers file
    let sudoers = parse_sudoers()?;

    // build context given a path
    let mut context = build_context(sudo_options, &sudoers)?;

    // check sudoers file for permission
    let policy = check_sudoers(&sudoers, &context);

    // see if user must be authenticated
    match policy.authorization() {
        Authorization::Required => {
            // authenticate user using pam
            authenticate(&context)?;
        }
        Authorization::Passed => {}
        Authorization::Forbidden => {
            return Err(Error::auth(&format!(
                "i'm sorry {}, i'm afraid i can't do that",
                context.current_user.name
            )));
        }
    };

    apply_policy_to_context(&mut context, &policy)?;

    // build environment
    let current_env = std::env::vars_os().collect();
    let target_env = environment::get_target_environment(current_env, &context, &policy);

    // run command and return corresponding exit code
    log_command_execution(&context);
    Ok(sudo_exec::run_command(context, target_env)?)
}

fn log_command_execution(context: &Context) {
    let pwd = escape_os_str_lossy(
        std::env::current_dir()
            .as_ref()
            .map(|s| s.as_os_str())
            .unwrap_or_else(|_| OsStr::new("unknown")),
    );
    let user = context.target_user.name.escape_debug().collect::<String>();
    auth_info!(
        "{} : PWD={} ; USER={} ; COMMAND={}",
        &context.current_user.name,
        pwd,
        user,
        &context.command
    );
}

fn main() {
    match sudo_process() {
        Ok(status) => {
            if let Some(code) = status.code() {
                std::process::exit(code);
            } else {
                std::process::exit(1);
            }
        }
        Err(error) => {
            diagnostic!("{error}");
            std::process::exit(1);
        }
    }
}
