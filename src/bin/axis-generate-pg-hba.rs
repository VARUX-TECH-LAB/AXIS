use varux_db_guard::security::pg_hba::generate_pg_hba_recommendation;

fn main() {
    match run() {
        Ok(output) => {
            println!("{output}");
        }
        Err(error) => {
            eprintln!("ERROR: {error}");
            print_usage();
            std::process::exit(2);
        }
    }
}

fn run() -> anyhow::Result<String> {
    let mut database = None;
    let mut role = None;
    let mut proxy_cidr = None;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--db" | "--database" => database = args.next(),
            "--role" | "--user" => role = args.next(),
            "--proxy-cidr" => proxy_cidr = args.next(),
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            _ => anyhow::bail!("unknown argument {arg}"),
        }
    }

    generate_pg_hba_recommendation(
        database
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--db is required"))?,
        role.as_deref()
            .ok_or_else(|| anyhow::anyhow!("--role is required"))?,
        proxy_cidr
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--proxy-cidr is required"))?,
    )
}

fn print_usage() {
    eprintln!("usage: axis-generate-pg-hba --db <database> --role <role> --proxy-cidr <cidr>");
}
