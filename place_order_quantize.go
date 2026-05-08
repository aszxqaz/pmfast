package pmfast

import "math/big"

var (
	usdcStep2dp  = big.NewInt(10_000) // fixed6 multiple for max 2 decimals
	shareStep4dp = big.NewInt(100)    // fixed6 multiple for max 4 decimals
)

func quantizeFixed6Floor(x *big.Int, step *big.Int) {
	if x == nil || x.Sign() == 0 {
		return
	}
	if step == nil || step.Sign() <= 0 {
		return
	}
	x.Quo(x, step)
	x.Mul(x, step)
}

// quantizeMarketableAmounts applies CLOB precision constraints for marketable orders (FOK/FAK).
// BUY: makerAmount=USDC (2dp), takerAmount=shares (4dp)
// SELL: makerAmount=shares (4dp), takerAmount=USDC (2dp)
func quantizeMarketableAmounts(orderType OrderType, side Side, o *Order) {
	if o == nil {
		return
	}
	if orderType != OrderTypeFOK && orderType != OrderTypeFAK {
		return
	}
	switch side {
	case SideBuy:
		quantizeFixed6Floor(o.MakerAmount.Int, usdcStep2dp)
		quantizeFixed6Floor(o.TakerAmount.Int, shareStep4dp)
	case SideSell:
		quantizeFixed6Floor(o.MakerAmount.Int, shareStep4dp)
		quantizeFixed6Floor(o.TakerAmount.Int, usdcStep2dp)
	}
}
