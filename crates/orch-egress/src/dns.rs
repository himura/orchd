use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use orch_policy::Denial;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use crate::proxy::Session;

const TTL_SECONDS: u32 = 60;
/// 512 バイトの応答に収める。
const MAX_ANSWERS: usize = 8;
const MAX_CONCURRENT: usize = 64;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) async fn serve(socket: UdpSocket, session: Arc<Session>) {
    let socket = Arc::new(socket);
    let mut queries = JoinSet::new();
    let mut buffer = [0; 4096];
    loop {
        while queries.len() >= MAX_CONCURRENT {
            queries.join_next().await;
        }
        while queries.try_join_next().is_some() {}
        let (length, peer) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(error) => {
                tracing::warn!(%error, "failed to receive a DNS query");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !session.listen.accepts(peer) {
            continue;
        }
        let query = buffer[..length].to_vec();
        queries.spawn(respond(socket.clone(), session.clone(), query, peer));
    }
}

async fn respond(socket: Arc<UdpSocket>, session: Arc<Session>, query: Vec<u8>, peer: SocketAddr) {
    let Some(response) = answer(&session, &query).await else {
        return;
    };
    match response.to_vec() {
        Ok(bytes) => {
            if let Err(error) = socket.send_to(&bytes, peer).await {
                tracing::debug!(%error, "failed to send a DNS response");
            }
        }
        Err(error) => tracing::warn!(%error, "failed to encode a DNS response"),
    }
}

async fn answer(session: &Session, query: &[u8]) -> Option<Message> {
    let query = Message::from_vec(query).ok()?;
    if query.metadata.message_type != MessageType::Query {
        return None;
    }
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    let [question] = query.queries.as_slice() else {
        response.metadata.response_code = ResponseCode::FormErr;
        return Some(response);
    };
    response.add_query(question.clone());
    if query.metadata.op_code != OpCode::Query || question.query_class() != DNSClass::IN {
        response.metadata.response_code = ResponseCode::NotImp;
        return Some(response);
    }

    let name = question.name().to_ascii();
    let destination = match session.rules.check_resolve(&name) {
        Ok(destination) => destination,
        Err(denial) => {
            response.metadata.response_code = record_denial(session, &name, denial).await;
            return Some(response);
        }
    };
    let record_type = question.query_type();
    if !matches!(record_type, RecordType::A | RecordType::AAAA) {
        return Some(response);
    }
    // 問い合わせの綴りではなく、ポリシーに書かれた名前だけを外に出す。
    let resolved = tokio::time::timeout(
        RESOLVE_TIMEOUT,
        session
            .upstream
            .resolve(&destination.host, destination.private_network),
    )
    .await;
    let Ok(Ok(addresses)) = resolved else {
        response.metadata.response_code = ResponseCode::ServFail;
        return Some(response);
    };
    let answers = addresses.into_iter().filter_map(|ip| match ip {
        IpAddr::V4(ip) if record_type == RecordType::A => Some(RData::A(ip.into())),
        IpAddr::V6(ip) if record_type == RecordType::AAAA => Some(RData::AAAA(ip.into())),
        _ => None,
    });
    for data in answers.take(MAX_ANSWERS) {
        response.add_answer(Record::from_rdata(
            question.name().clone(),
            TTL_SECONDS,
            data,
        ));
    }
    Some(response)
}

async fn record_denial(session: &Session, name: &str, denial: Denial) -> ResponseCode {
    match session.record_denial("dns", name, &denial).await {
        Ok(()) => ResponseCode::NXDomain,
        Err(_) => ResponseCode::ServFail,
    }
}
