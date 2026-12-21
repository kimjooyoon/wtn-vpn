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
