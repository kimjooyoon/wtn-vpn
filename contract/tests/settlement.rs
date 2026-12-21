use access_escrow::*;
use cosmwasm_std::{coin, Addr};
use cw_multi_test::{App, ContractWrapper, Executor};

#[test]
fn escrow_is_buyer_scoped_and_conserves_balance() {
    let mut app = App::new(|r, api, s| {
        r.bank
            .init_balance(s, &api.addr_make("buyer"), vec![coin(5000, "utest")])
            .unwrap()
    });
    let [buyer, vendor, treasury] = ["buyer", "vendor", "treasury"].map(|k| app.api().addr_make(k));
    let code = app.store_code(Box::new(ContractWrapper::new(execute, instantiate, query)));
    let plan = Plan {
        provider: vendor.to_string(),
        treasury: treasury.to_string(),
        price: coin(1001, "utest"),
        fee_bps: 500,
        hold_seconds: 60,
        access_seconds: 3600,
    };
    let contract = app
        .instantiate_contract(code, vendor.clone(), &plan, &[], "access", None)
        .unwrap();
    let view = |app: &App| {
        app.wrap()
            .query_wasm_smart::<Access>(
                &contract,
                &Query::Pass {
                    buyer: buyer.to_string(),
                },
            )
            .unwrap()
    };
    let balance = |app: &App, addr: &Addr| {
        app.wrap()
            .query_balance(addr, "utest")
            .unwrap()
            .amount
            .to_string()
    };
    let funds = std::slice::from_ref(&plan.price);
    let fund = |order| Action::Fund {
        order,
        peer: "ab".repeat(32),
    };
    let pay = |order| Action::Activate { order };
    let refund = |order| Action::Refund { order };
    let call = |app: &mut App, user: &Addr, m, coins: &[_]| {
        app.execute_contract(user.clone(), contract.clone(), &m, coins)
    };
    assert!(call(&mut app, &buyer, fund(1), &[coin(999, "utest")]).is_err());
    assert!(call(&mut app, &buyer, fund(2), funds).is_err());
    call(&mut app, &buyer, fund(1), funds).unwrap();
    assert_eq!(view(&app).state, "funded");
    assert!(call(&mut app, &vendor, pay(1), &[]).is_err());
    assert!(call(&mut app, &buyer, refund(1), &[]).is_err());
    assert!(call(&mut app, &buyer, pay(1), funds).is_err());
    assert_eq!(balance(&app, &contract), "1001");
    app.update_block(|b| b.time = b.time.plus_seconds(60));
    assert!(call(&mut app, &buyer, pay(1), &[]).is_err());
    call(&mut app, &buyer, refund(1), &[]).unwrap();
    assert!(call(&mut app, &buyer, refund(1), &[]).is_err());
    assert_eq!(balance(&app, &buyer), "5000");
    assert!(call(&mut app, &buyer, fund(1), funds).is_err());
    call(&mut app, &buyer, fund(2), funds).unwrap();
    assert!(call(&mut app, &buyer, pay(1), &[]).is_err());
    call(&mut app, &buyer, pay(2), &[]).unwrap();
    assert!(call(&mut app, &buyer, pay(2), &[]).is_err());
    assert!(call(&mut app, &buyer, fund(3), funds).is_err());
    assert_eq!(view(&app).state, "active");
    assert_eq!(balance(&app, &buyer), "3999");
    assert_eq!(balance(&app, &vendor), "951");
    assert_eq!(balance(&app, &treasury), "50");
    assert_eq!(balance(&app, &contract), "0");
    app.update_block(|b| b.time = b.time.plus_seconds(3600));
    assert_eq!(view(&app).state, "idle");
    call(&mut app, &buyer, fund(3), funds).unwrap();
}

#[test]
fn series_conserves_each_period_and_caps_live_grants() {
    let mut app = App::new(|r, api, s| {
        r.bank
            .init_balance(s, &api.addr_make("buyer"), vec![coin(400000, "utest")])
            .unwrap()
    });
    let [buyer, vendor, treasury] = ["buyer", "vendor", "treasury"].map(|s| app.api().addr_make(s));
    let code = app.store_code(Box::new(ContractWrapper::new(execute, instantiate, query)));
    let plan = Plan {
        provider: vendor.to_string(),
        treasury: treasury.to_string(),
        price: coin(1001, "utest"),
        fee_bps: 500,
        hold_seconds: 60,
        access_seconds: 3600,
    };
    let addr = app
        .instantiate_contract(code, vendor.clone(), &plan, &[], "series", None)
        .unwrap();
    let grant = |app: &App| {
        app.wrap()
            .query_wasm_smart::<Access>(
                &addr,
                &Query::Pass {
                    buyer: buyer.to_string(),
                },
            )
            .unwrap()
    };
    let balances = |app: &App| {
        [&buyer, &addr, &vendor, &treasury].map(|a| {
            app.wrap()
                .query_balance(a, "utest")
                .unwrap()
                .amount
                .to_string()
                .parse::<u64>()
                .unwrap()
        })
    };
    let call = |app: &mut App, user: &Addr, msg: Action, funds: &[_]| {
        app.execute_contract(user.clone(), addr.clone(), &msg, funds)
    };
    let fund = |order, periods| Action::FundSeries {
        order,
        peer: "ab".repeat(32),
        periods,
    };
    let activate = |order, periods| Action::ActivateSeries { order, periods };
    let settle = |order| Action::Settle {
        buyer: buyer.to_string(),
        order,
    };
    let funds = [coin(150150, "utest")];
    for n in [0, 1, 366, u16::MAX] {
        assert!(plan.terms(n).is_err() || n == 1);
        assert!(call(&mut app, &buyer, fund(1, n), &funds).is_err());
    }
    let mut long = plan.clone();
    long.access_seconds = 31536000;
    assert!(long.terms(2).is_err());
    long.access_seconds = 60;
    long.price.amount = cosmwasm_std::Uint256::MAX;
    assert!(long.terms(2).is_err());
    assert!(call(&mut app, &buyer, fund(1, 150), &[coin(150149, "utest")]).is_err());
    call(&mut app, &buyer, fund(1, 150), &funds).unwrap();
    assert!(call(&mut app, &buyer, settle(1), &[]).is_err());
    app.update_block(|b| b.time = b.time.plus_seconds(60));
    call(&mut app, &buyer, Action::Refund { order: 1 }, &[]).unwrap();
    assert_eq!(balances(&app), [400000, 0, 0, 0]);
    call(&mut app, &buyer, fund(2, 150), &funds).unwrap();
    assert!(call(&mut app, &buyer, Action::Activate { order: 2 }, &[]).is_err());
    assert!(call(&mut app, &buyer, activate(2, 149), &[]).is_err());
    call(&mut app, &buyer, activate(2, 150), &[]).unwrap();
    let start = app.block_info().time.seconds();
    assert_eq!(balances(&app), [249850, 150150, 0, 0]);
    assert_eq!(grant(&app).pass.active_until, start + 3600);
    assert!(call(&mut app, &vendor, settle(2), &[]).is_err());
    assert!(call(&mut app, &buyer, settle(1), &[]).is_err());
    app.update_block(|b| b.time = b.time.plus_seconds(3600));
    assert_eq!(grant(&app).pass.active_until, start + 7200);
    call(&mut app, &buyer, settle(2), &[]).unwrap();
    assert_eq!(balances(&app), [397998, 0, 1902, 100]);
    assert_eq!(grant(&app).pass.active_until, start + 7200);
    assert!(call(&mut app, &buyer, settle(2), &[]).is_err());
    app.update_block(|b| b.time = b.time.plus_seconds(3600));
    call(&mut app, &buyer, fund(3, 150), &funds).unwrap();
    call(&mut app, &buyer, activate(3, 150), &[]).unwrap();
    app.update_block(|b| b.time = b.time.plus_seconds(150 * 3600));
    assert_eq!(grant(&app).state, "settleable");
    assert!(call(&mut app, &buyer, fund(4, 150), &funds).is_err());
    call(&mut app, &vendor, settle(3), &[]).unwrap();
    assert_eq!(balances(&app), [247848, 0, 144552, 7600]);
    assert_eq!(grant(&app).state, "idle");
    assert!(call(&mut app, &vendor, settle(3), &[]).is_err());
}
