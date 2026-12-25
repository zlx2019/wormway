//! How the congestion control does on lines of all kinds: a server sends as much as it can to a
//! client, or as much as it was told.

mod common;

use std::sync::Arc;
use std::time::Duration;

use quinn::congestion::{BbrConfig, ControllerFactory, CubicConfig};
use wormway_quic::Speed;

use crate::common::{Line, Measured, Pair};

/// Makes the congestion control of a connection.
type Factory = fn() -> Arc<dyn ControllerFactory + Send + Sync>;

/// One second.
const SECOND: Duration = Duration::from_secs(1);

/// A line for `megabits` per second and round trips of `rtt` milliseconds, with a queue for as much
/// as `queue` of what is on its way then, that loses `loss` of everything.
fn line(megabits: f64, rtt: u64, queue: f64, loss: f64) -> Line {
    let (speed, rtt) = (megabits * 125_000.0, Duration::from_millis(rtt));
    Line {
        speed,
        delay: rtt / 2,
        // There is room for a few packets on any.
        queue: (speed * rtt.as_secs_f64() * queue).max(15_000.0),
        loss,
        together: Duration::ZERO,
        limit: None,
    }
}

/// The way back, which is good enough for the answers.
fn back(down: Line) -> Line {
    Line {
        speed: down.speed.max(1_250_000.0),
        queue: 10_000_000.0,
        limit: None,
        ..down
    }
}

/// How fast this is by itself.
fn ours() -> Arc<dyn ControllerFactory + Send + Sync> {
    Arc::new(Speed::default())
}

/// Sends over `down`, and returns what came of it for `time` after `before`, with the part of the
/// line that was used in place of the speed.
async fn send(down: Line, control: Factory, before: Duration, time: Duration) -> Measured {
    fastrand::seed(7);
    let pair = Pair::connect(down, back(down), control()).await;
    pair.flood();
    let mut stream = pair.client.accept_uni().await.expect("a stream");
    pair.measure(&mut stream, before).await.expect("more");
    let measured = pair.measure(&mut stream, time).await.expect("more");
    measured.of(down.limit.map_or(down.speed, |(speed, _)| speed))
}

/// Has `count` connections send over `down`, which begin one after the other. Returns what came of
/// each for `time` after `before`, with the part of the line that it got in place of the speed, or
/// why one of them broke.
async fn share(
    down: Line,
    control: Factory,
    count: usize,
    before: Duration,
    time: Duration,
) -> Result<Vec<Measured>, quinn::ReadError> {
    fastrand::seed(7);
    let mut pairs = vec![Pair::connect(down, back(down), control()).await];
    pairs[0].flood();
    while pairs.len() < count {
        tokio::time::sleep(SECOND / 3).await;
        let next = pairs[0].again(control()).await;
        next.flood();
        pairs.push(next);
    }
    let measuring = pairs.into_iter().map(|pair| {
        tokio::spawn(async move {
            let mut stream = pair.client.accept_uni().await?;
            pair.measure(&mut stream, before).await?;
            pair.measure(&mut stream, time).await
        })
    });
    let mut shares = Vec::new();
    for measured in measuring.collect::<Vec<_>>() {
        shares.push(measured.await.expect("no panic")?.of(down.speed));
    }
    Ok(shares)
}

/// A connection keeps as much until it has arrived as a fast line with long round trips takes, which
/// is more than it begins with.
#[tokio::test(start_paused = true)]
async fn makes_room_for_fast_lines() {
    fastrand::seed(7);
    let down = line(320.0, 100, 1.0, 0.0);
    for (makes_room, expected) in [(true, 0.85..1.0), (false, 0.2..0.3)] {
        let speed = Arc::new(Speed::default());
        let pair = Pair::connect(down, back(down), speed.clone()).await;
        pair.server.set_send_window(1 << 20);
        pair.flood();
        let mut stream = pair.client.accept_uni().await.expect("a stream");
        let measuring = async {
            pair.measure(&mut stream, 4 * SECOND).await.expect("more");
            pair.measure(&mut stream, 8 * SECOND).await.expect("more")
        };
        let measured = tokio::select! {
            () = speed.make_room(&pair.server), if makes_room => return,
            measured = measuring => measured.of(down.speed),
        };
        assert!(expected.contains(&measured.speed), "{measured:?}");
    }
}

/// Lines are used for nearly all that they can carry, and nothing waits in front of them for long,
/// however much room there is for that.
#[tokio::test(start_paused = true)]
async fn uses_lines_without_filling_queues() {
    for (megabits, rtt, queue) in [
        (20.0, 50, 1.0),
        (20.0, 200, 1.0),
        (20.0, 50, 5.0),
        (3.0, 100, 1.0),
        (20.0, 5, 2.0),
    ] {
        let name = format!("{megabits} Mbit, {rtt} ms, {queue}");
        let measured = send(
            line(megabits, rtt, queue, 0.0),
            ours,
            4 * SECOND,
            8 * SECOND,
        )
        .await;
        assert!(measured.speed > 0.9, "{name}: {measured:?}");
        assert!(measured.loss < 0.02, "{name}: {measured:?}");
        let most = Duration::from_millis(rtt).mul_f64(1.2) + Duration::from_millis(10);
        assert!(measured.rtt < most, "{name}: {measured:?}");
    }
}

/// Losses that have nothing to do with how much is sent do not slow anything down much, and those
/// that do stay few.
#[tokio::test(start_paused = true)]
async fn tells_losses_apart() {
    let limited = Line {
        limit: Some((2_500_000.0, 100_000.0)),
        ..line(200.0, 100, 1.0, 0.0)
    };
    for (name, down, least, most) in [
        ("5% lost", line(20.0, 200, 1.0, 0.05), 0.75, 0.07),
        ("10% lost", line(20.0, 200, 1.0, 0.1), 0.6, 0.13),
        ("a short queue", line(20.0, 50, 0.1, 0.0), 0.85, 0.05),
        ("a limit", limited, 0.85, 0.12),
    ] {
        let measured = send(down, ours, 5 * SECOND, 10 * SECOND).await;
        assert!(measured.speed > least, "{name}: {measured:?}");
        assert!(measured.loss < most, "{name}: {measured:?}");
    }
}

/// Answers that come together do not make it look as if there was more room, or less, also when they
/// do so much less often than a round trip takes.
#[tokio::test(start_paused = true)]
async fn copes_with_answers_that_come_together() {
    for (rtt, both_ways, together) in [
        (50, true, 20),
        (20, true, 30),
        (5, false, 20),
        (10, false, 50),
        (30, false, 100),
    ] {
        fastrand::seed(7);
        let line = line(20.0, rtt, 5.0, 0.0);
        let together = Duration::from_millis(together);
        let batched = Line { together, ..line };
        let down = if both_ways { batched } else { line };
        let pair = Pair::connect(down, back(batched), ours()).await;
        pair.flood();
        let mut stream = pair.client.accept_uni().await.unwrap();
        pair.measure(&mut stream, 5 * SECOND).await.unwrap();
        let measured = pair.measure(&mut stream, 8 * SECOND).await.unwrap();
        let measured = measured.of(down.speed);
        // With other seeds it is as little as 0.83 for 5 ms, and 0.86 for 30 ms.
        assert!(
            measured.speed > 0.8 && measured.loss < 0.02,
            "{rtt} ms, {together:?}: {measured:?}"
        );
    }
}

/// When a line becomes faster, slower or longer, so does what is sent, within a few seconds.
#[tokio::test(start_paused = true)]
async fn follows_changes() {
    for (before, after, wait) in [
        ((20.0, 100), (4.0, 100), 4),
        ((4.0, 100), (20.0, 100), 4),
        // Nearly everything gets lost at first.
        ((50.0, 100), (2.0, 100), 2),
        // It takes ten seconds until the round trips of before mean nothing.
        ((20.0, 20), (20.0, 200), 15),
    ] {
        fastrand::seed(7);
        let [first, then] = [before, after].map(|(megabits, rtt)| line(megabits, rtt, 1.0, 0.0));
        let pair = Pair::connect(first, back(first), ours()).await;
        pair.flood();
        let mut stream = pair.client.accept_uni().await.unwrap();
        pair.measure(&mut stream, 5 * SECOND).await.unwrap();
        pair.change(then);
        pair.measure(&mut stream, wait * SECOND).await.unwrap();
        let measured = pair.measure(&mut stream, 5 * SECOND).await.unwrap();
        let measured = measured.of(then.speed);
        assert!(
            measured.speed > 0.85 && measured.loss < 0.03,
            "{before:?} -> {after:?}: {measured:?}"
        );
    }
}

/// Connections that share a line all get something, those that come later and those that do it in
/// another way too, and not much gets lost.
#[tokio::test(start_paused = true)]
async fn shares_lines() {
    let cubic: Factory = || Arc::new(CubicConfig::default());
    for (name, first, second, least) in [
        ("both ours", ours as Factory, ours as Factory, 0.25),
        ("ours first", ours, cubic, 0.08),
        ("ours last", cubic, ours, 0.08),
    ] {
        fastrand::seed(7);
        let down = line(20.0, 50, 1.0, 0.0);
        let one = Pair::connect(down, back(down), first()).await;
        one.flood();
        let mut from_one = one.client.accept_uni().await.unwrap();
        one.measure(&mut from_one, 4 * SECOND).await.unwrap();
        let two = one.again(second()).await;
        two.flood();
        let mut from_two = two.client.accept_uni().await.unwrap();
        for (time, counts) in [(8 * SECOND, false), (12 * SECOND, true)] {
            let measured = tokio::join!(
                one.measure(&mut from_one, time),
                two.measure(&mut from_two, time)
            );
            let [one, two] = [measured.0, measured.1].map(|side| side.unwrap().of(down.speed));
            if counts {
                assert!(one.speed.min(two.speed) > least, "{name}: {one:?} {two:?}");
                assert!(one.speed + two.speed > 0.9, "{name}: {one:?} {two:?}");
                // With other seeds it is as much as 0.04 if both are ours.
                assert!(one.loss < 0.05, "{name}: {one:?}");
            }
        }
    }
}

/// Where several share a line, little of what they send is in vain, and all of them get something.
/// If each of them went by its best moments, up to a quarter would get lost.
#[tokio::test(start_paused = true)]
async fn wastes_little_in_a_crowd() {
    for (queue, most) in [(1.0, 0.12), (2.0, 0.08)] {
        let down = line(20.0, 20, queue, 0.0);
        let shares = share(down, ours, 4, 5 * SECOND, 10 * SECOND).await;
        let shares = shares.expect("no broken connection");
        let speeds = shares.iter().map(|share| share.speed);
        assert!(speeds.clone().sum::<f64>() > 0.93, "{queue}: {shares:?}");
        assert!(speeds.fold(1.0, f64::min) > 0.12, "{queue}: {shares:?}");
        // It is the same for all of them.
        assert!(shares[0].loss < most, "{queue}: {shares:?}");
    }
}

/// Once a connection is told how fast to be, it is, whatever gets lost, for as long as it is told
/// so.
#[tokio::test(start_paused = true)]
async fn keeps_to_a_speed() {
    for (rtt, loss) in [(0, 0.0), (5, 0.0), (50, 0.0), (200, 0.0), (100, 0.1)] {
        fastrand::seed(7);
        let mut down = line(30.0, rtt, 1.0, loss);
        if rtt == 0 {
            // What is due while one packet waits for its answer leaves together.
            down.queue = 60_000.0;
        }
        let speed = Arc::new(Speed::default());
        let pair = Pair::connect(down, back(down), speed.clone()).await;
        pair.flood();
        let mut stream = pair.client.accept_uni().await.unwrap();
        for megabits in [15.0, 7.0, 0.0] {
            speed.fix((megabits * 125_000.0) as u64);
            assert_eq!(speed.fixed(), (megabits * 125_000.0) as u64);
            pair.measure(&mut stream, 5 * SECOND).await.unwrap();
            let measured = pair.measure(&mut stream, 5 * SECOND).await.unwrap();
            // There are a few bytes besides in every packet.
            let (told, expected) = match (megabits, loss > 0.0) {
                (0.0, true) => (30.0, 0.6..1.0),
                (0.0, false) => (30.0, 0.95..1.0),
                // How much gets lost is not the same all the time.
                (_, true) => (megabits, 0.9..1.06),
                (_, false) => (megabits, 0.96..1.0),
            };
            let used = measured.of(told * 125_000.0).speed;
            assert!(
                expected.contains(&used),
                "{rtt} ms, {megabits}: {measured:?}"
            );
        }
    }
}

/// Prints how this compares with what quinn has: `cargo test --release -p wormway-quic --test
/// congestion compare -- --ignored --nocapture`.
#[tokio::test(start_paused = true)]
#[ignore = "it only prints"]
async fn compare() {
    let controls: [(&str, Factory); 3] = [
        ("wormway", ours),
        ("quinn bbr", || Arc::new(BbrConfig::default())),
        ("quinn cubic", || Arc::new(CubicConfig::default())),
    ];
    let fast = Line {
        queue: 500_000.0,
        ..line(1000.0, 0, 0.0, 0.0)
    };
    for (name, down) in [
        ("50 Mbit, 50 ms", line(50.0, 50, 1.0, 0.0)),
        ("50 Mbit, 200 ms", line(50.0, 200, 1.0, 0.0)),
        ("50 Mbit, 200 ms, 1% lost", line(50.0, 200, 1.0, 0.01)),
        ("50 Mbit, 200 ms, 5% lost", line(50.0, 200, 1.0, 0.05)),
        ("50 Mbit, 200 ms, 10% lost", line(50.0, 200, 1.0, 0.1)),
        ("50 Mbit, 50 ms, a short queue", line(50.0, 50, 0.1, 0.0)),
        ("50 Mbit, 50 ms, a long queue", line(50.0, 50, 5.0, 0.0)),
        ("5 Mbit, 100 ms", line(5.0, 100, 1.0, 0.0)),
        ("50 Mbit, 5 ms", line(50.0, 5, 2.0, 0.0)),
        ("1 Gbit, 1 ms", line(1000.0, 1, 4.0, 0.0)),
        ("1 Gbit, 0 ms", fast),
    ] {
        println!("{name}");
        for (control, factory) in controls {
            fastrand::seed(7);
            let pair = Pair::connect(down, back(down), factory()).await;
            pair.flood();
            let mut stream = pair.client.accept_uni().await.unwrap();
            let first = pair.measure(&mut stream, 5 * SECOND).await;
            let then = pair.measure(&mut stream, 15 * SECOND).await;
            match (first, then) {
                (Ok(first), Ok(then)) => println!(
                    "  {control:<12} {:>5.1}%, then {:>5.1}%, {:>5.1} ms, {:>4.1}% lost",
                    first.of(down.speed).speed * 100.0,
                    then.of(down.speed).speed * 100.0,
                    then.rtt.as_secs_f64() * 1000.0,
                    then.loss * 100.0
                ),
                (Err(error), _) | (_, Err(error)) => println!("  {control:<12} {error}"),
            }
        }
    }
    for (name, down) in [
        ("4 on 50 Mbit, 50 ms", line(50.0, 50, 1.0, 0.0)),
        ("4 on 50 Mbit, 200 ms", line(50.0, 200, 1.0, 0.0)),
        ("4 on 50 Mbit, 50 ms, 5% lost", line(50.0, 50, 1.0, 0.05)),
        (
            "4 on 50 Mbit, 50 ms, a short queue",
            line(50.0, 50, 0.1, 0.0),
        ),
    ] {
        println!("{name}");
        for (control, factory) in controls {
            let shares = match share(down, factory, 4, 5 * SECOND, 15 * SECOND).await {
                Ok(shares) => shares,
                Err(error) => {
                    println!("  {control:<12} {error}");
                    continue;
                }
            };
            let speeds = shares.iter().map(|share| share.speed * 100.0);
            println!(
                "  {control:<12} {:>5.1}%, {:>4.1}% at least, {:>5.1} ms, {:>4.1}% lost",
                speeds.clone().sum::<f64>(),
                speeds.fold(100.0, f64::min),
                shares[0].rtt.as_secs_f64() * 1000.0,
                shares[0].loss * 100.0
            );
        }
    }
}
