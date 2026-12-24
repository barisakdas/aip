package orders

// Order is one customer order.
type Order struct {
	ID    string
	Total int64 // minor currency units
}

// List returns every order.
func List() []Order { return nil }

// ExportAll writes every order as CSV.
func ExportAll() string { return ExportCSV(List()) }
