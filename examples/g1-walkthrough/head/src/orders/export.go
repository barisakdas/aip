package orders

import (
	"strconv"
	"strings"
)

// ExportCSV writes orders as CSV with a header line. Totals are minor currency units.
func ExportCSV(orders []Order) string {
	var b strings.Builder
	b.WriteString("id,total\n")
	for _, o := range orders {
		b.WriteString(o.ID + "," + strconv.FormatInt(o.Total, 10) + "\n")
	}
	return b.String()
}
