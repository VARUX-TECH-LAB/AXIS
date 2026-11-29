use axis_contract::{
    Decision, Effect, EffectPair, EffectSet, EffectSource, Target, TargetKind, Unknown,
    UnknownReason, UnknownSeverity,
};
use varux_db_guard::pgwire::extended::messages::{
    decode_bind_payload, decode_execute_payload, decode_parse_payload,
};

fn pg_relation(kind: TargetKind, name: &str) -> Target {
    Target {
        kind,
        db: Some("app".to_string()),
        schema: Some("public".to_string()),
        name: Some(name.to_string()),
    }
}

fn pair(target: Target, effect: Effect) -> EffectPair {
    EffectPair { target, effect }
}

fn check(
    label: &str,
    effects: Vec<EffectPair>,
    reason: Option<UnknownReason>,
    source: EffectSource,
) {
    let expected = EffectSet::from_parts(
        effects.into_iter().collect(),
        reason
            .into_iter()
            .map(|reason| Unknown {
                reason,
                severity: UnknownSeverity::Block,
            })
            .collect(),
        source,
    );
    let wire = serde_json::to_vec(&expected).unwrap();
    let roundtrip: EffectSet = serde_json::from_slice(&wire).unwrap();
    assert_eq!(roundtrip, expected);
    assert_eq!(serde_json::to_vec(&roundtrip).unwrap(), wire);
    if reason.is_some() {
        assert_eq!(roundtrip.decision_floor(), Decision::Block);
    }
    println!("PG_IR {label} {}", String::from_utf8(wire).unwrap());
}

#[test]
fn phase5a_pg_ir_preserves_pg_shapes() {
    use Effect::*;
    use TargetKind::*;

    let rows = [
        (
            "WITH moved AS (DELETE FROM public.maas RETURNING id) INSERT INTO public.rapor SELECT id FROM moved",
            vec![pair(pg_relation(Table, "maas"), Write), pair(pg_relation(Table, "rapor"), Write)],
            None,
        ),
        (
            "WITH c AS (SELECT id FROM public.maas) UPDATE public.rapor SET id=c.id FROM c RETURNING rapor.id",
            vec![pair(pg_relation(Table, "maas"), Read), pair(pg_relation(Table, "rapor"), Write)],
            None,
        ),
        (
            "SELECT * FROM app.public.maas",
            vec![pair(pg_relation(Table, "maas"), Read)],
            None,
        ),
        (
            "SET search_path = public",
            vec![pair(Target::new(Session, "search_path"), SessionState), pair(Target::new(Schema, "public"), SessionState)],
            None,
        ),
        (
            "COPY public.maas TO '/tmp/report'",
            vec![pair(pg_relation(Table, "maas"), Read), pair(Target::new(File, "/tmp/report"), FileIo)],
            None,
        ),
        (
            "DO $$ BEGIN NULL; END $$",
            vec![pair(Target::new(Routine, "anonymous_do"), ProgramExec)],
            Some(UnknownReason::DynamicSql),
        ),
        (
            "SELECT pg_catalog.pg_read_file('/tmp/report')",
            vec![pair(Target::new(File, "/tmp/report"), FileIo)],
            None,
        ),
        (
            "INSERT INTO public.v_maas VALUES (1)",
            vec![pair(pg_relation(View, "v_maas"), Write)],
            Some(UnknownReason::ViewResolutionRequired),
        ),
        (
            "UPDATE public.triggered SET amount = 1",
            vec![pair(pg_relation(Table, "triggered"), Write)],
            Some(UnknownReason::TriggerDependency),
        ),
        (
            "VACUUM public.maas",
            vec![pair(pg_relation(Table, "maas"), Metadata)],
            None,
        ),
        (
            "ALTER ROLE some_role LOGIN",
            vec![pair(Target::new(Role, "some_role"), Privilege)],
            None,
        ),
        (
            "GRANT SELECT ON public.maas TO some_role",
            vec![pair(pg_relation(Table, "maas"), Privilege), pair(Target::new(Role, "some_role"), Privilege)],
            None,
        ),
    ];
    for (sql, effects, reason) in rows {
        let parsed = pg_query::parse(sql).unwrap_or_else(|error| panic!("{sql}: {error}"));
        assert_eq!(parsed.protobuf.stmts.len(), 1);
        check(sql, effects, reason, EffectSource::ParseTree);
    }
}

#[test]
fn phase5a_pg_ir_distinguishes_parse_bind_execute() {
    let parse =
        decode_parse_payload(b"s\0SELECT * FROM public.maas WHERE id = $1\0\0\x01\0\0\0\x17")
            .unwrap();
    let bind = decode_bind_payload(b"p\0s\0\0\0\0\x01\0\0\0\x01\x01\0\0").unwrap();
    let execute = decode_execute_payload(b"p\0\0\0\0\0").unwrap();
    assert_eq!(parse.statement_name, bind.statement_name);
    assert_eq!(bind.portal_name, execute.portal_name);
    assert_eq!(bind.parameter_count, 1);
    assert_eq!(
        pg_query::parse(&parse.sql_template)
            .unwrap()
            .protobuf
            .stmts
            .len(),
        1
    );
    check(
        "Parse",
        vec![pair(
            Target::new(
                TargetKind::Session,
                format!("statement:{}", parse.statement_name),
            ),
            Effect::SessionState,
        )],
        None,
        EffectSource::WireCommand,
    );
    check(
        "Bind",
        vec![pair(
            Target::new(TargetKind::Session, format!("portal:{}", bind.portal_name)),
            Effect::SessionState,
        )],
        None,
        EffectSource::WireCommand,
    );
    check(
        "Execute",
        vec![pair(pg_relation(TargetKind::Table, "maas"), Effect::Read)],
        None,
        EffectSource::WireCommand,
    );
}
