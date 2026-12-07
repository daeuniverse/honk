use super::*;

pub(crate) fn project(
    query: &[u8],
    response: &[u8],
    ingress: IngressProfile,
    budget: &mut usize,
) -> Result<Vec<DnsAnswer>, ProjectionError> {
    project_parsed(&context(query, ingress)?, response, budget)
}

pub(crate) fn project_parsed(
    query: &QueryContext,
    response: &[u8],
    budget: &mut usize,
) -> Result<Vec<DnsAnswer>, ProjectionError> {
    let charge = measure(query, response, *budget)?;
    // The complete expansion is charged before allocating any answer strings/vector.
    *budget -= charge;
    let mut answers = Vec::with_capacity(usize::from(read_u16(response, 6)?));
    let mut result: Result<(), ProjectionError> = Ok(());
    visit_response(query, response, |record| {
        if record.section != Section::Answer || result.is_err() {
            return;
        }
        result = (|| {
            let mut name = [0; 255];
            let (length, end) = parse_name_into(response, record.wire.start, &mut name)
                .map_err(|_| ProjectionError::Invalid)?;
            let rtype = read_u16(response, end)?;
            let mut owner = String::new();
            write_name(&mut owner, &name[..length]).map_err(|_| ProjectionError::Invalid)?;
            let mut data = String::new();
            write_data(&mut data, response, rtype, end + 10, record.wire.end)?;
            answers.push(DnsAnswer {
                name: owner,
                rtype: record_type(rtype),
                class: record_class(read_u16(response, end + 2)?),
                ttl: read_u32(response, end + 4)?,
                data,
            });
            Ok(())
        })();
    })?;
    result?;
    Ok(answers)
}

pub(crate) fn status(response: &[u8]) -> String {
    if response.len() > usize::from(u16::MAX)
        || response
            .get(4..6)
            .is_none_or(|count| count != [0, 1] && count != [0, 0])
    {
        return "INVALID".into();
    }
    let Ok(code) = super::super::response_rcode(response) else {
        return "INVALID".into();
    };
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        11 => "DSOTYPENI",
        16 => "BADVERS",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        _ => return format!("RCODE{code}"),
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_JSON_BYTES: usize = 256 * 1024;

    fn response(query: &[u8], count: u16) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&count.to_be_bytes());
        response
    }

    #[test]
    fn compressed_expansion_fails_as_a_whole_before_spending_budget() {
        let domain = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let query = crate::dns::forwarder::build_dns_query(&domain, 5);
        let mut wire = response(&query, 2000);
        for _ in 0..2000 {
            wire.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        }
        let mut budget = MAX_JSON_BYTES;
        assert!(matches!(
            project(&query, &wire, IngressProfile::Tcp, &mut budget),
            Err(ProjectionError::Budget)
        ));
        assert_eq!(budget, MAX_JSON_BYTES);
        let mut malformed = response(&query, 1);
        let position = malformed.len();
        malformed.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2]);
        let pointer = 0xc000 | (position as u16 + 12);
        malformed.extend_from_slice(&pointer.to_be_bytes());
        assert!(matches!(
            project(&query, &malformed, IngressProfile::Tcp, &mut budget),
            Err(ProjectionError::Invalid)
        ));
    }

    #[test]
    fn unknown_data_and_binary_labels_are_not_clipped_or_lossy() {
        let mut query = crate::dns::forwarder::build_dns_query("x.example", 65000);
        query[13] = 0xff;
        let mut wire = response(&query, 1);
        wire.extend_from_slice(&[
            0xc0, 12, 0xfd, 0xe8, 0, 3, 0xff, 0xff, 0xff, 0xff, 0, 4, 0, 0xff, 0x10, 0x20,
        ]);
        let mut budget = MAX_JSON_BYTES;
        let rows = project(&query, &wire, IngressProfile::Tcp, &mut budget).unwrap();
        assert_eq!(rows[0].name, "\\255.example.");
        assert_eq!(rows[0].rtype, "TYPE65000");
        assert_eq!(rows[0].class, "CH");
        assert_eq!(rows[0].ttl, u32::MAX);
        assert_eq!(rows[0].data, "\\# 4 00FF1020");
    }

    #[test]
    fn extended_status_and_questionless_refusal_use_wire_facts() {
        let query = crate::dns::forwarder::build_dns_query("example.com", 1);
        let mut wire = response(&query, 0);
        wire[10..12].copy_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&[0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0]);
        assert_eq!(status(&wire), "BADVERS");
        wire[3] |= 5;
        assert_eq!(status(&wire), "BADALG");
        let mut malformed = wire.clone();
        let length = malformed.len();
        malformed[length - 2..].copy_from_slice(&1u16.to_be_bytes());
        malformed.push(0);
        assert_eq!(status(&malformed), "INVALID");
        let mut refused = [0; 12];
        refused[2..4].copy_from_slice(&0x8185u16.to_be_bytes());
        let mut budget = MAX_JSON_BYTES;
        assert!(
            project(
                &query,
                &refused,
                IngressProfile::Udp {
                    advertised_size: 512
                },
                &mut budget
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(status(&refused), "REFUSED");
        refused[3] &= !15;
        assert!(
            project(
                &query,
                &refused,
                IngressProfile::Udp {
                    advertised_size: 512
                },
                &mut budget
            )
            .is_err()
        );
    }
}
