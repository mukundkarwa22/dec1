import React, { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import axios from 'axios';
import './App.css';

// Import UI components
import { Button } from './components/ui/button';
import { Input } from './components/ui/input';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from './components/ui/tabs';
import { Badge } from './components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from './components/ui/dialog';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from './components/ui/select';
import { Label } from './components/ui/label';
import { Textarea } from './components/ui/textarea';
import { Toaster } from './components/ui/sonner';
import { toast } from 'sonner';
import { 
  Package, 
  Users, 
  ShoppingCart, 
  BarChart3, 
  Plus, 
  Edit, 
  Eye,
  Factory,
  Truck,
  Clock,
  IndianRupee,
  User,
  Phone,
  MapPin,
  Calendar,
  CheckCircle,
  AlertCircle,
  TrendingUp,
  Search,
  X,
  MoreHorizontal
} from 'lucide-react';

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL;
const API = `${BACKEND_URL}/api`;

// Auth Context
const AuthContext = React.createContext();

const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(localStorage.getItem('token'));
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const initializeAuth = async () => {
      const storedToken = localStorage.getItem('token');
      if (storedToken) {
        setToken(storedToken);
        axios.defaults.headers.common['Authorization'] = `Bearer ${storedToken}`;
        
        // Try to fetch user info to validate token
        try {
          const response = await axios.get(`${API}/dashboard/stats`);
          // If successful, token is valid
        } catch (error) {
          // Token is invalid, clear it
          localStorage.removeItem('token');
          setToken(null);
          delete axios.defaults.headers.common['Authorization'];
        }
      }
      setIsLoading(false);
    };

    initializeAuth();
  }, []);

  useEffect(() => {
    if (token) {
      axios.defaults.headers.common['Authorization'] = `Bearer ${token}`;
    }
  }, [token]);

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-orange-50 via-amber-50 to-yellow-50 flex items-center justify-center">
        <div className="text-center">
          <div className="w-16 h-16 bg-gradient-to-br from-orange-500 to-amber-600 rounded-xl flex items-center justify-center mx-auto mb-4">
            <Factory className="w-8 h-8 text-white animate-pulse" />
          </div>
          <p className="text-gray-600">Loading...</p>
        </div>
      </div>
    );
  }

  const login = async (username, password) => {
    try {
      const response = await axios.post(`${API}/auth/login`, { username, password });
      const { access_token, user: userData } = response.data;
      
      setToken(access_token);
      setUser(userData);
      localStorage.setItem('token', access_token);
      axios.defaults.headers.common['Authorization'] = `Bearer ${access_token}`;
      
      return { success: true };
    } catch (error) {
      return { success: false, error: error.response?.data?.detail || 'Login failed' };
    }
  };

  const logout = () => {
    setToken(null);
    setUser(null);
    localStorage.removeItem('token');
    delete axios.defaults.headers.common['Authorization'];
  };

  return (
    <AuthContext.Provider value={{ user, token, login, logout, isLoading }}>
      {children}
    </AuthContext.Provider>
  );
};

const useAuth = () => {
  const context = React.useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

// Login Component
const Login = () => {
  const [formData, setFormData] = useState({ username: '', password: '' });
  const [loading, setLoading] = useState(false);
  const { login } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    
    const result = await login(formData.username, formData.password);
    
    if (result.success) {
      toast.success('Login successful!');
      navigate('/', { replace: true });
    } else {
      toast.error(result.error);
    }
    
    setLoading(false);
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-orange-50 via-amber-50 to-yellow-50 flex items-center justify-center p-4">
      <Card className="w-full max-w-md shadow-xl border-0 bg-white/80 backdrop-blur-sm">
        <CardHeader className="text-center space-y-4">
          <div className="mx-auto w-16 h-16 bg-gradient-to-br from-orange-500 to-amber-600 rounded-xl flex items-center justify-center">
            <Factory className="w-8 h-8 text-white" />
          </div>
          <div>
            <CardTitle className="text-2xl font-bold text-gray-900">Industry Management</CardTitle>
            <CardDescription className="text-gray-600">Toran & Akashkandil Manufacturing</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="username">Username</Label>
              <Input
                id="username"
                type="text"
                placeholder="Enter username"
                value={formData.username}
                onChange={(e) => setFormData({ ...formData, username: e.target.value })}
                required
                className="h-11"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password">Password</Label>
              <Input
                id="password"
                type="password"
                placeholder="Enter password"
                value={formData.password}
                onChange={(e) => setFormData({ ...formData, password: e.target.value })}
                required
                className="h-11"
              />
            </div>
            <Button 
              type="submit" 
              className="w-full h-11 bg-gradient-to-r from-orange-500 to-amber-600 hover:from-orange-600 hover:to-amber-700 text-white font-medium"
              disabled={loading}
            >
              {loading ? 'Signing in...' : 'Sign In'}
            </Button>
          </form>
          <div className="mt-6 p-4 bg-blue-50 rounded-lg border border-blue-200">
            <p className="text-sm text-blue-800 font-medium mb-2">Demo Credentials:</p>
            <p className="text-xs text-blue-700">Username: admin | Password: admin123</p>
            <p className="text-xs text-blue-700">Username: manager | Password: manager123</p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
};

// Dashboard Component
const Dashboard = () => {
  const [stats, setStats] = useState({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchStats();
  }, []);

  const fetchStats = async () => {
    try {
      const response = await axios.get(`${API}/dashboard/stats`);
      setStats(response.data);
    } catch (error) {
      toast.error('Failed to fetch dashboard stats');
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        {[1, 2, 3, 4].map((i) => (
          <Card key={i} className="animate-pulse">
            <CardContent className="p-6">
              <div className="h-4 bg-gray-200 rounded w-3/4 mb-2"></div>
              <div className="h-8 bg-gray-200 rounded w-1/2"></div>
            </CardContent>
          </Card>
        ))}
      </div>
    );
  }

  const statCards = [
    {
      title: 'Total Products',
      value: stats.total_products || 0,
      icon: Package,
      color: 'from-blue-500 to-cyan-600',
      bgColor: 'bg-blue-50',
      textColor: 'text-blue-700'
    },
    {
      title: 'Pending Orders',
      value: stats.pending_orders || 0,
      icon: ShoppingCart,
      color: 'from-orange-500 to-red-600',
      bgColor: 'bg-orange-50',
      textColor: 'text-orange-700'
    },
    {
      title: 'Active Laborers',
      value: stats.total_laborers || 0,
      icon: Users,
      color: 'from-green-500 to-emerald-600',
      bgColor: 'bg-green-50',
      textColor: 'text-green-700'
    },
    {
      title: 'Stock Ready',
      value: stats.total_stock_ready || 0,
      icon: Package,
      color: 'from-purple-500 to-indigo-600',
      bgColor: 'bg-purple-50',
      textColor: 'text-purple-700'
    }
  ];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        {statCards.map((stat, index) => (
          <Card key={index} className={`${stat.bgColor} border-0 shadow-lg hover:shadow-xl transition-all duration-200`}>
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className={`text-sm font-medium ${stat.textColor}`}>{stat.title}</p>
                  <p className="text-3xl font-bold text-gray-900 mt-2">{stat.value}</p>
                </div>
                <div className={`w-12 h-12 rounded-xl bg-gradient-to-br ${stat.color} flex items-center justify-center`}>
                  <stat.icon className="w-6 h-6 text-white" />
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card className="shadow-lg border-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <TrendingUp className="w-5 h-5 text-blue-600" />
              Stock Overview
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="flex justify-between items-center p-3 bg-green-50 rounded-lg">
                <span className="text-sm font-medium text-green-800">Ready to Dispatch</span>
                <span className="text-lg font-bold text-green-900">{stats.total_stock_ready || 0}</span>
              </div>
              <div className="flex justify-between items-center p-3 bg-yellow-50 rounded-lg">
                <span className="text-sm font-medium text-yellow-800">In Preparation</span>
                <span className="text-lg font-bold text-yellow-900">{stats.total_stock_preparation || 0}</span>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="shadow-lg border-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <BarChart3 className="w-5 h-5 text-purple-600" />
              Work Overview
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="flex justify-between items-center p-3 bg-blue-50 rounded-lg">
                <span className="text-sm font-medium text-blue-800">Total Orders</span>
                <span className="text-lg font-bold text-blue-900">{stats.total_orders || 0}</span>
              </div>
              <div className="flex justify-between items-center p-3 bg-purple-50 rounded-lg">
                <span className="text-sm font-medium text-purple-800">Active Assignments</span>
                <span className="text-lg font-bold text-purple-900">{stats.active_assignments || 0}</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
};

// Stock Management Component
const StockManagement = () => {
  const [stock, setStock] = useState([]);
  const [filteredStock, setFilteredStock] = useState([]);
  const [orders, setOrders] = useState([]);
  const [filteredOrders, setFilteredOrders] = useState([]);
  const [loading, setLoading] = useState(true);
  const [activeView, setActiveView] = useState('stock');
  const [showUpdateDialog, setShowUpdateDialog] = useState(false);
  const [selectedStock, setSelectedStock] = useState(null);
  const [showOrderDialog, setShowOrderDialog] = useState(false);
  const [showOrderDetailsDialog, setShowOrderDetailsDialog] = useState(false);
  const [selectedOrder, setSelectedOrder] = useState(null);
  const [stockSearchTerm, setStockSearchTerm] = useState('');
  const [orderSearchTerm, setOrderSearchTerm] = useState('');
  const [orderStatusFilter, setOrderStatusFilter] = useState('all');
  const [stockUpdate, setStockUpdate] = useState({ ready_quantity: '', preparation_quantity: '' });
  const [newOrder, setNewOrder] = useState({
    company_name: '',
    product_id: '',
    quantity: ''
  });

  useEffect(() => {
    fetchStockAndOrders();
  }, []);

  const fetchStockAndOrders = async () => {
    try {
      const [stockRes, ordersRes] = await Promise.all([
        axios.get(`${API}/stock`),
        axios.get(`${API}/orders`)
      ]);
      setStock(stockRes.data);
      setFilteredStock(stockRes.data);
      setOrders(ordersRes.data);
      setFilteredOrders(ordersRes.data);
    } catch (error) {
      toast.error('Failed to fetch data');
    } finally {
      setLoading(false);
    }
  };

  // Search and filter logic for stock
  useEffect(() => {
    let filtered = stock;
    if (stockSearchTerm) {
      filtered = filtered.filter(item =>
        item.product_code.toLowerCase().includes(stockSearchTerm.toLowerCase()) ||
        item.product_name.toLowerCase().includes(stockSearchTerm.toLowerCase())
      );
    }
    setFilteredStock(filtered);
  }, [stock, stockSearchTerm]);

  // Search and filter logic for orders
  useEffect(() => {
    let filtered = orders;
    if (orderSearchTerm) {
      filtered = filtered.filter(order =>
        order.company_name.toLowerCase().includes(orderSearchTerm.toLowerCase()) ||
        order.product_code.toLowerCase().includes(orderSearchTerm.toLowerCase()) ||
        order.product_name.toLowerCase().includes(orderSearchTerm.toLowerCase())
      );
    }
    if (orderStatusFilter !== 'all') {
      filtered = filtered.filter(order => order.status === orderStatusFilter);
    }
    setFilteredOrders(filtered);
  }, [orders, orderSearchTerm, orderStatusFilter]);

  const handleUpdateStock = async (e) => {
    e.preventDefault();
    try {
      await axios.put(`${API}/stock`, {
        product_id: selectedStock.product_id,
        ready_quantity: stockUpdate.ready_quantity ? parseInt(stockUpdate.ready_quantity) : undefined,
        preparation_quantity: stockUpdate.preparation_quantity ? parseInt(stockUpdate.preparation_quantity) : undefined
      });
      
      toast.success('Stock updated successfully');
      setShowUpdateDialog(false);
      setSelectedStock(null);
      setStockUpdate({ ready_quantity: '', preparation_quantity: '' });
      fetchStockAndOrders();
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to update stock');
    }
  };

  const handleCreateOrder = async (e) => {
    e.preventDefault();
    try {
      await axios.post(`${API}/orders`, {
        ...newOrder,
        quantity: parseInt(newOrder.quantity)
      });
      
      toast.success('Order created successfully');
      setShowOrderDialog(false);
      setNewOrder({ company_name: '', product_id: '', quantity: '' });
      fetchStockAndOrders();
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to create order');
    }
  };

  const getStatusBadge = (status) => {
    const statusConfig = {
      pending: { bg: 'bg-yellow-100 text-yellow-800', text: 'Pending' },
      in_progress: { bg: 'bg-blue-100 text-blue-800', text: 'In Progress' },
      completed: { bg: 'bg-green-100 text-green-800', text: 'Completed' },
      dispatched: { bg: 'bg-purple-100 text-purple-800', text: 'Dispatched' }
    };
    
    const config = statusConfig[status] || statusConfig.pending;
    return <Badge className={`${config.bg} hover:${config.bg}`}>{config.text}</Badge>;
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-2xl font-bold text-gray-900">Stock & Orders</h2>
          <p className="text-gray-600">Manage inventory and track orders</p>
        </div>
        <div className="flex gap-2">
          <Dialog open={showOrderDialog} onOpenChange={setShowOrderDialog}>
            <DialogTrigger asChild>
              <Button className="bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700 text-white">
                <Plus className="w-4 h-4 mr-2" />
                New Order
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Create New Order</DialogTitle>
                <DialogDescription>Add a new order from a company</DialogDescription>
              </DialogHeader>
              <form onSubmit={handleCreateOrder} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="company">Company Name</Label>
                  <Input
                    id="company"
                    placeholder="Enter company name"
                    value={newOrder.company_name}
                    onChange={(e) => setNewOrder({ ...newOrder, company_name: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="product">Product</Label>
                  <Select value={newOrder.product_id} onValueChange={(value) => setNewOrder({ ...newOrder, product_id: value })}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select product" />
                    </SelectTrigger>
                    <SelectContent>
                      {stock.map((item) => (
                        <SelectItem key={item.product_id} value={item.product_id}>
                          {item.product_code} - {item.product_name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="quantity">Quantity</Label>
                  <Input
                    id="quantity"
                    type="number"
                    placeholder="Enter quantity"
                    value={newOrder.quantity}
                    onChange={(e) => setNewOrder({ ...newOrder, quantity: e.target.value })}
                    required
                  />
                </div>
                <div className="flex justify-end gap-2">
                  <Button type="button" variant="outline" onClick={() => setShowOrderDialog(false)}>
                    Cancel
                  </Button>
                  <Button type="submit" className="bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700">
                    Create Order
                  </Button>
                </div>
              </form>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      <Tabs value={activeView} onValueChange={setActiveView} className="space-y-4">
        <TabsList className="grid w-full grid-cols-2 bg-white shadow-sm border">
          <TabsTrigger value="stock" className="flex items-center gap-2">
            <Package className="w-4 h-4" />
            Stock Overview
          </TabsTrigger>
          <TabsTrigger value="orders" className="flex items-center gap-2">
            <ShoppingCart className="w-4 h-4" />
            Orders
          </TabsTrigger>
        </TabsList>

        <TabsContent value="stock">
          {/* Stock Search */}
          <div className="mb-6 p-4 bg-white rounded-lg shadow-sm border">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-4 h-4" />
              <Input
                placeholder="Search stock by product code or name..."
                value={stockSearchTerm}
                onChange={(e) => setStockSearchTerm(e.target.value)}
                className="pl-10 pr-4"
              />
              {stockSearchTerm && (
                <button
                  onClick={() => setStockSearchTerm('')}
                  className="absolute right-3 top-1/2 transform -translate-y-1/2 text-gray-400 hover:text-gray-600"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-6">
            {loading ? (
              Array.from({ length: 6 }).map((_, i) => (
                <Card key={i} className="animate-pulse">
                  <CardContent className="p-6">
                    <div className="h-4 bg-gray-200 rounded w-1/2 mb-4"></div>
                    <div className="h-6 bg-gray-200 rounded w-3/4 mb-2"></div>
                    <div className="h-4 bg-gray-200 rounded w-1/3"></div>
                  </CardContent>
                </Card>
              ))
            ) : filteredStock.length === 0 ? (
              <div className="col-span-full text-center py-12">
                <Package className="w-12 h-12 text-gray-400 mx-auto mb-4" />
                <h3 className="text-lg font-medium text-gray-900 mb-2">No stock found</h3>
                <p className="text-gray-600">
                  {stockSearchTerm
                    ? 'Try adjusting your search criteria'
                    : 'No stock data available'}
                </p>
              </div>
            ) : (
              filteredStock.map((item) => (
                <Card key={item.id} className="hover:shadow-lg transition-shadow border-0 shadow-md">
                  <CardContent className="p-6">
                    <div className="flex justify-between items-start mb-4">
                      <Badge variant={item.product_type === 'toran' ? 'default' : 'secondary'} className="text-xs">
                        {item.product_type.toUpperCase()}
                      </Badge>
                      <span className="text-sm font-mono text-gray-500">{item.product_code}</span>
                    </div>
                    <h3 className="font-semibold text-gray-900 mb-4">{item.product_name}</h3>
                    
                    <div className="space-y-3">
                      <div className="flex justify-between items-center p-3 bg-green-50 rounded-lg">
                        <div className="flex items-center gap-2">
                          <CheckCircle className="w-4 h-4 text-green-600" />
                          <span className="text-sm font-medium text-green-800">Ready</span>
                        </div>
                        <span className="text-lg font-bold text-green-900">{item.ready_quantity}</span>
                      </div>
                      
                      <div className="flex justify-between items-center p-3 bg-yellow-50 rounded-lg">
                        <div className="flex items-center gap-2">
                          <Clock className="w-4 h-4 text-yellow-600" />
                          <span className="text-sm font-medium text-yellow-800">Preparing</span>
                        </div>
                        <span className="text-lg font-bold text-yellow-900">{item.preparation_quantity}</span>
                      </div>
                    </div>
                    
                    <Button
                      onClick={() => {
                        setSelectedStock(item);
                        setStockUpdate({
                          ready_quantity: item.ready_quantity.toString(),
                          preparation_quantity: item.preparation_quantity.toString()
                        });
                        setShowUpdateDialog(true);
                      }}
                      variant="outline"
                      size="sm"
                      className="w-full mt-4 hover:bg-blue-50 hover:border-blue-300"
                    >
                      <Edit className="w-4 h-4 mr-2" />
                      Update Stock
                    </Button>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>

        <TabsContent value="orders">
          {/* Orders Search and Filter */}
          <div className="flex flex-col sm:flex-row gap-4 p-4 bg-white rounded-lg shadow-sm border mb-6">
            <div className="flex-1 relative">
              <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-4 h-4" />
              <Input
                placeholder="Search orders by company or product..."
                value={orderSearchTerm}
                onChange={(e) => setOrderSearchTerm(e.target.value)}
                className="pl-10 pr-4"
              />
              {orderSearchTerm && (
                <button
                  onClick={() => setOrderSearchTerm('')}
                  className="absolute right-3 top-1/2 transform -translate-y-1/2 text-gray-400 hover:text-gray-600"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
            <Select value={orderStatusFilter} onValueChange={setOrderStatusFilter}>
              <SelectTrigger className="w-full sm:w-[180px]">
                <SelectValue placeholder="Filter by status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Status</SelectItem>
                <SelectItem value="pending">Pending</SelectItem>
                <SelectItem value="in_progress">In Progress</SelectItem>
                <SelectItem value="completed">Completed</SelectItem>
                <SelectItem value="dispatched">Dispatched</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-4">
            {loading ? (
              <div className="space-y-4">
                {Array.from({ length: 5 }).map((_, i) => (
                  <Card key={i} className="animate-pulse">
                    <CardContent className="p-6">
                      <div className="h-4 bg-gray-200 rounded w-1/4 mb-2"></div>
                      <div className="h-6 bg-gray-200 rounded w-1/2"></div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            ) : filteredOrders.length === 0 ? (
              <div className="text-center py-12">
                <ShoppingCart className="w-12 h-12 text-gray-400 mx-auto mb-4" />
                <h3 className="text-lg font-medium text-gray-900 mb-2">No orders found</h3>
                <p className="text-gray-600">
                  {orderSearchTerm || orderStatusFilter !== 'all'
                    ? 'Try adjusting your search or filter criteria'
                    : 'No orders available'}
                </p>
              </div>
            ) : (
              filteredOrders.map((order) => (
                <Card key={order.id} className="hover:shadow-lg transition-shadow border-0 shadow-md">
                  <CardContent className="p-6">
                    <div className="flex justify-between items-start mb-4">
                      <div>
                        <h3 className="font-semibold text-gray-900 text-lg">{order.company_name}</h3>
                        <p className="text-gray-600 text-sm">{order.product_code} - {order.product_name}</p>
                      </div>
                      {getStatusBadge(order.status)}
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                      <div>
                        <span className="text-gray-600">Quantity:</span>
                        <p className="font-medium text-gray-900">{order.quantity} pieces</p>
                      </div>
                      <div>
                        <span className="text-gray-600">Order Date:</span>
                        <p className="font-medium text-gray-900">
                          {new Date(order.order_date).toLocaleDateString()}
                        </p>
                      </div>
                      <div>
                        <span className="text-gray-600">Product Type:</span>
                        <p className="font-medium text-gray-900 capitalize">{order.product_type}</p>
                      </div>
                      <div className="flex justify-end gap-2">
                        <Button 
                          variant="outline" 
                          size="sm"
                          onClick={() => {
                            setSelectedOrder(order);
                            setShowOrderDetailsDialog(true);
                          }}
                        >
                          <Eye className="w-4 h-4 mr-2" />
                          View Details
                        </Button>
                        <Select>
                          <SelectTrigger className="w-auto h-8">
                            <MoreHorizontal className="w-4 h-4" />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="in_progress">Mark In Progress</SelectItem>
                            <SelectItem value="completed">Mark Completed</SelectItem>
                            <SelectItem value="dispatched">Mark Dispatched</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>
      </Tabs>

      {/* Stock Update Dialog */}
      <Dialog open={showUpdateDialog} onOpenChange={setShowUpdateDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Update Stock</DialogTitle>
            <DialogDescription>
              Update stock levels for {selectedStock?.product_name} ({selectedStock?.product_code})
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleUpdateStock} className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="ready">Ready Quantity</Label>
                <Input
                  id="ready"
                  type="number"
                  placeholder="0"
                  value={stockUpdate.ready_quantity}
                  onChange={(e) => setStockUpdate({ ...stockUpdate, ready_quantity: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="prep">Preparation Quantity</Label>
                <Input
                  id="prep"
                  type="number"
                  placeholder="0"
                  value={stockUpdate.preparation_quantity}
                  onChange={(e) => setStockUpdate({ ...stockUpdate, preparation_quantity: e.target.value })}
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setShowUpdateDialog(false)}>
                Cancel
              </Button>
              <Button type="submit" className="bg-gradient-to-r from-blue-500 to-cyan-600 hover:from-blue-600 hover:to-cyan-700">
                Update Stock
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
};

// Labor Management Component
const LaborManagement = () => {
  const [laborers, setLaborers] = useState([]);
  const [assignments, setAssignments] = useState([]);
  const [products, setProducts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [activeView, setActiveView] = useState('assignments');
  const [showLaborerDialog, setShowLaborerDialog] = useState(false);
  const [showAssignmentDialog, setShowAssignmentDialog] = useState(false);
  const [showUpdateDialog, setShowUpdateDialog] = useState(false);
  const [selectedAssignment, setSelectedAssignment] = useState(null);
  
  const [newLaborer, setNewLaborer] = useState({
    name: '',
    contact: '',
    address: ''
  });
  
  const [newAssignment, setNewAssignment] = useState({
    laborer_id: '',
    product_id: '',
    material_weight_given: '',
    pieces_expected: ''
  });
  
  const [assignmentUpdate, setAssignmentUpdate] = useState({
    pieces_completed: '',
    payment_made: ''
  });

  useEffect(() => {
    fetchLaborData();
  }, []);

  const fetchLaborData = async () => {
    try {
      const [laborersRes, assignmentsRes, productsRes] = await Promise.all([
        axios.get(`${API}/laborers`),
        axios.get(`${API}/labor-assignments`),
        axios.get(`${API}/products`)
      ]);
      setLaborers(laborersRes.data);
      setAssignments(assignmentsRes.data);
      setProducts(productsRes.data);
    } catch (error) {
      toast.error('Failed to fetch labor data');
    } finally {
      setLoading(false);
    }
  };

  const handleCreateLaborer = async (e) => {
    e.preventDefault();
    try {
      await axios.post(`${API}/laborers`, newLaborer);
      toast.success('Laborer added successfully');
      setShowLaborerDialog(false);
      setNewLaborer({ name: '', contact: '', address: '' });
      fetchLaborData();
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to add laborer');
    }
  };

  const handleCreateAssignment = async (e) => {
    e.preventDefault();
    try {
      await axios.post(`${API}/labor-assignments`, {
        ...newAssignment,
        material_weight_given: parseFloat(newAssignment.material_weight_given),
        pieces_expected: parseInt(newAssignment.pieces_expected)
      });
      toast.success('Assignment created successfully');
      setShowAssignmentDialog(false);
      setNewAssignment({ laborer_id: '', product_id: '', material_weight_given: '', pieces_expected: '' });
      fetchLaborData();
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to create assignment');
    }
  };

  const handleUpdateAssignment = async (e) => {
    e.preventDefault();
    try {
      await axios.put(`${API}/labor-assignments/${selectedAssignment.id}`, {
        pieces_completed: assignmentUpdate.pieces_completed ? parseInt(assignmentUpdate.pieces_completed) : undefined,
        payment_made: assignmentUpdate.payment_made ? parseFloat(assignmentUpdate.payment_made) : undefined
      });
      toast.success('Assignment updated successfully');
      setShowUpdateDialog(false);
      setSelectedAssignment(null);
      setAssignmentUpdate({ pieces_completed: '', payment_made: '' });
      fetchLaborData();
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to update assignment');
    }
  };

  const getAssignmentStatus = (status) => {
    const statusConfig = {
      assigned: { bg: 'bg-blue-100 text-blue-800', text: 'Assigned' },
      in_progress: { bg: 'bg-yellow-100 text-yellow-800', text: 'In Progress' },
      completed: { bg: 'bg-green-100 text-green-800', text: 'Completed' },
      paid: { bg: 'bg-purple-100 text-purple-800', text: 'Paid' }
    };
    
    const config = statusConfig[status] || statusConfig.assigned;
    return <Badge className={`${config.bg} hover:${config.bg}`}>{config.text}</Badge>;
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-2xl font-bold text-gray-900">Labor Management</h2>
          <p className="text-gray-600">Manage workers and track assignments</p>
        </div>
        <div className="flex gap-2">
          <Dialog open={showLaborerDialog} onOpenChange={setShowLaborerDialog}>
            <DialogTrigger asChild>
              <Button variant="outline">
                <Plus className="w-4 h-4 mr-2" />
                Add Laborer
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Add New Laborer</DialogTitle>
                <DialogDescription>Register a new worker</DialogDescription>
              </DialogHeader>
              <form onSubmit={handleCreateLaborer} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="name">Name</Label>
                  <Input
                    id="name"
                    placeholder="Enter laborer name"
                    value={newLaborer.name}
                    onChange={(e) => setNewLaborer({ ...newLaborer, name: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="contact">Contact</Label>
                  <Input
                    id="contact"
                    placeholder="Enter phone number"
                    value={newLaborer.contact}
                    onChange={(e) => setNewLaborer({ ...newLaborer, contact: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="address">Address</Label>
                  <Textarea
                    id="address"
                    placeholder="Enter address"
                    value={newLaborer.address}
                    onChange={(e) => setNewLaborer({ ...newLaborer, address: e.target.value })}
                    required
                  />
                </div>
                <div className="flex justify-end gap-2">
                  <Button type="button" variant="outline" onClick={() => setShowLaborerDialog(false)}>
                    Cancel
                  </Button>
                  <Button type="submit" className="bg-gradient-to-r from-blue-500 to-cyan-600 hover:from-blue-600 hover:to-cyan-700">
                    Add Laborer
                  </Button>
                </div>
              </form>
            </DialogContent>
          </Dialog>
          
          <Dialog open={showAssignmentDialog} onOpenChange={setShowAssignmentDialog}>
            <DialogTrigger asChild>
              <Button className="bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700 text-white">
                <Plus className="w-4 h-4 mr-2" />
                New Assignment
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Create Work Assignment</DialogTitle>
                <DialogDescription>Assign work to a laborer</DialogDescription>
              </DialogHeader>
              <form onSubmit={handleCreateAssignment} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="laborer">Laborer</Label>
                  <Select value={newAssignment.laborer_id} onValueChange={(value) => setNewAssignment({ ...newAssignment, laborer_id: value })}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select laborer" />
                    </SelectTrigger>
                    <SelectContent>
                      {laborers.map((laborer) => (
                        <SelectItem key={laborer.id} value={laborer.id}>
                          {laborer.name} - {laborer.contact}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="product">Product</Label>
                  <Select value={newAssignment.product_id} onValueChange={(value) => setNewAssignment({ ...newAssignment, product_id: value })}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select product" />
                    </SelectTrigger>
                    <SelectContent>
                      {products.map((product) => (
                        <SelectItem key={product.id} value={product.id}>
                          {product.code} - {product.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label htmlFor="weight">Material Weight (g)</Label>
                    <Input
                      id="weight"
                      type="number"
                      step="0.01"
                      placeholder="0.00"
                      value={newAssignment.material_weight_given}
                      onChange={(e) => setNewAssignment({ ...newAssignment, material_weight_given: e.target.value })}
                      required
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="pieces">Expected Pieces</Label>
                    <Input
                      id="pieces"
                      type="number"
                      placeholder="0"
                      value={newAssignment.pieces_expected}
                      onChange={(e) => setNewAssignment({ ...newAssignment, pieces_expected: e.target.value })}
                      required
                    />
                  </div>
                </div>
                <div className="flex justify-end gap-2">
                  <Button type="button" variant="outline" onClick={() => setShowAssignmentDialog(false)}>
                    Cancel
                  </Button>
                  <Button type="submit" className="bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700">
                    Create Assignment
                  </Button>
                </div>
              </form>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      <Tabs value={activeView} onValueChange={setActiveView} className="space-y-4">
        <TabsList className="grid w-full grid-cols-2 bg-white shadow-sm border">
          <TabsTrigger value="assignments" className="flex items-center gap-2">
            <Clock className="w-4 h-4" />
            Assignments
          </TabsTrigger>
          <TabsTrigger value="laborers" className="flex items-center gap-2">
            <Users className="w-4 h-4" />
            Laborers
          </TabsTrigger>
        </TabsList>

        <TabsContent value="assignments">
          <div className="space-y-4">
            {loading ? (
              Array.from({ length: 5 }).map((_, i) => (
                <Card key={i} className="animate-pulse">
                  <CardContent className="p-6">
                    <div className="h-4 bg-gray-200 rounded w-1/4 mb-2"></div>
                    <div className="h-6 bg-gray-200 rounded w-1/2"></div>
                  </CardContent>
                </Card>
              ))
            ) : (
              assignments.map((assignment) => (
                <Card key={assignment.id} className="hover:shadow-lg transition-shadow border-0 shadow-md">
                  <CardContent className="p-6">
                    <div className="flex justify-between items-start mb-4">
                      <div>
                        <h3 className="font-semibold text-gray-900 text-lg">{assignment.laborer_name}</h3>
                        <p className="text-gray-600 text-sm">{assignment.product_code} - {assignment.product_name}</p>
                      </div>
                      {getAssignmentStatus(assignment.status)}
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                      <div className="bg-blue-50 p-3 rounded-lg">
                        <span className="text-xs text-blue-600 font-medium">Expected</span>
                        <p className="text-lg font-bold text-blue-900">{assignment.pieces_expected}</p>
                      </div>
                      <div className="bg-green-50 p-3 rounded-lg">
                        <span className="text-xs text-green-600 font-medium">Completed</span>
                        <p className="text-lg font-bold text-green-900">{assignment.pieces_completed}</p>
                      </div>
                      <div className="bg-yellow-50 p-3 rounded-lg">
                        <span className="text-xs text-yellow-600 font-medium">Payment Due</span>
                        <p className="text-lg font-bold text-yellow-900 flex items-center">
                          <IndianRupee className="w-4 h-4 mr-1" />
                          {assignment.payment_due.toFixed(2)}
                        </p>
                      </div>
                      <div className="bg-purple-50 p-3 rounded-lg">
                        <span className="text-xs text-purple-600 font-medium">Payment Made</span>
                        <p className="text-lg font-bold text-purple-900 flex items-center">
                          <IndianRupee className="w-4 h-4 mr-1" />
                          {assignment.payment_made.toFixed(2)}
                        </p>
                      </div>
                    </div>
                    
                    <div className="flex justify-between items-center text-sm text-gray-600 mb-4">
                      <span>Material: {assignment.material_weight_given}g</span>
                      <span>Rate: ₹{assignment.per_piece_rate}/piece</span>
                      <span>Assigned: {new Date(assignment.assigned_date).toLocaleDateString()}</span>
                    </div>
                    
                    <div className="flex justify-end">
                      <Button
                        onClick={() => {
                          setSelectedAssignment(assignment);
                          setAssignmentUpdate({
                            pieces_completed: assignment.pieces_completed.toString(),
                            payment_made: assignment.payment_made.toString()
                          });
                          setShowUpdateDialog(true);
                        }}
                        variant="outline"
                        size="sm"
                        className="hover:bg-blue-50 hover:border-blue-300"
                      >
                        <Edit className="w-4 h-4 mr-2" />
                        Update Progress
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>

        <TabsContent value="laborers">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {loading ? (
              Array.from({ length: 6 }).map((_, i) => (
                <Card key={i} className="animate-pulse">
                  <CardContent className="p-6">
                    <div className="h-4 bg-gray-200 rounded w-3/4 mb-2"></div>
                    <div className="h-4 bg-gray-200 rounded w-1/2 mb-4"></div>
                    <div className="h-4 bg-gray-200 rounded w-2/3"></div>
                  </CardContent>
                </Card>
              ))
            ) : (
              laborers.map((laborer) => (
                <Card key={laborer.id} className="hover:shadow-lg transition-shadow border-0 shadow-md">
                  <CardContent className="p-6">
                    <div className="flex items-start gap-3 mb-4">
                      <div className="w-10 h-10 bg-gradient-to-br from-blue-500 to-cyan-600 rounded-full flex items-center justify-center">
                        <User className="w-5 h-5 text-white" />
                      </div>
                      <div className="flex-1">
                        <h3 className="font-semibold text-gray-900">{laborer.name}</h3>
                        <div className="flex items-center gap-1 text-sm text-gray-600 mt-1">
                          <Phone className="w-3 h-3" />
                          {laborer.contact}
                        </div>
                      </div>
                    </div>
                    
                    <div className="space-y-2 text-sm">
                      <div className="flex items-start gap-2">
                        <MapPin className="w-4 h-4 text-gray-400 mt-0.5 flex-shrink-0" />
                        <span className="text-gray-600">{laborer.address}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <Calendar className="w-4 h-4 text-gray-400" />
                        <span className="text-gray-600">
                          Joined: {new Date(laborer.created_at).toLocaleDateString()}
                        </span>
                      </div>
                    </div>
                    
                    <div className="mt-4 pt-4 border-t border-gray-100">
                      <div className="flex items-center gap-2">
                        <div className="w-2 h-2 bg-green-500 rounded-full"></div>
                        <span className="text-sm font-medium text-green-700">Active</span>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>
      </Tabs>

      {/* Assignment Update Dialog */}
      <Dialog open={showUpdateDialog} onOpenChange={setShowUpdateDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Update Assignment Progress</DialogTitle>
            <DialogDescription>
              Update progress for {selectedAssignment?.laborer_name} - {selectedAssignment?.product_name}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleUpdateAssignment} className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="completed">Pieces Completed</Label>
                <Input
                  id="completed"
                  type="number"
                  placeholder="0"
                  value={assignmentUpdate.pieces_completed}
                  onChange={(e) => setAssignmentUpdate({ ...assignmentUpdate, pieces_completed: e.target.value })}
                />
                <p className="text-xs text-gray-500">
                  Expected: {selectedAssignment?.pieces_expected} pieces
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="payment">Payment Made (₹)</Label>
                <Input
                  id="payment"
                  type="number"
                  step="0.01"
                  placeholder="0.00"
                  value={assignmentUpdate.payment_made}
                  onChange={(e) => setAssignmentUpdate({ ...assignmentUpdate, payment_made: e.target.value })}
                />
                <p className="text-xs text-gray-500">
                  Due: ₹{selectedAssignment?.payment_due?.toFixed(2)}
                </p>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setShowUpdateDialog(false)}>
                Cancel
              </Button>
              <Button type="submit" className="bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700">
                Update Progress
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
};

// Products Component
const Products = () => {
  const [products, setProducts] = useState([]);
  const [filteredProducts, setFilteredProducts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState('all');
  const [newProduct, setNewProduct] = useState({
    code: '',
    name: '',
    type: 'toran',
    per_piece_rate: '',
    raw_material_per_piece: ''
  });

  useEffect(() => {
    fetchProducts();
  }, []);

  const fetchProducts = async () => {
    try {
      const response = await axios.get(`${API}/products`);
      setProducts(response.data);
      setFilteredProducts(response.data);
    } catch (error) {
      toast.error('Failed to fetch products');
    } finally {
      setLoading(false);
    }
  };

  // Search and filter logic
  useEffect(() => {
    let filtered = products;

    // Filter by search term
    if (searchTerm) {
      filtered = filtered.filter(product =>
        product.code.toLowerCase().includes(searchTerm.toLowerCase()) ||
        product.name.toLowerCase().includes(searchTerm.toLowerCase())
      );
    }

    // Filter by type
    if (filterType !== 'all') {
      filtered = filtered.filter(product => product.type === filterType);
    }

    setFilteredProducts(filtered);
  }, [products, searchTerm, filterType]);

  const handleCreateProduct = async (e) => {
    e.preventDefault();
    try {
      await axios.post(`${API}/products`, {
        ...newProduct,
        per_piece_rate: parseFloat(newProduct.per_piece_rate),
        raw_material_per_piece: parseFloat(newProduct.raw_material_per_piece)
      });
      
      toast.success('Product created successfully');
      setShowCreateDialog(false);
      setNewProduct({
        code: '',
        name: '',
        type: 'toran',
        per_piece_rate: '',
        raw_material_per_piece: ''
      });
      fetchProducts();
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to create product');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-2xl font-bold text-gray-900">Products</h2>
          <p className="text-gray-600">Manage your toran and akashkandil products</p>
        </div>
        <Dialog open={showCreateDialog} onOpenChange={setShowCreateDialog}>
          <DialogTrigger asChild>
            <Button className="bg-gradient-to-r from-blue-500 to-cyan-600 hover:from-blue-600 hover:to-cyan-700 text-white">
              <Plus className="w-4 h-4 mr-2" />
              Add Product
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Create New Product</DialogTitle>
              <DialogDescription>Add a new product to your inventory</DialogDescription>
            </DialogHeader>
            <form onSubmit={handleCreateProduct} className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="code">Product Code</Label>
                  <Input
                    id="code"
                    placeholder="T-001"
                    value={newProduct.code}
                    onChange={(e) => setNewProduct({ ...newProduct, code: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="type">Type</Label>
                  <Select value={newProduct.type} onValueChange={(value) => setNewProduct({ ...newProduct, type: value })}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="toran">Toran</SelectItem>
                      <SelectItem value="akashkandil">Akashkandil</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="name">Product Name</Label>
                <Input
                  id="name"
                  placeholder="Enter product name"
                  value={newProduct.name}
                  onChange={(e) => setNewProduct({ ...newProduct, name: e.target.value })}
                  required
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="rate">Per Piece Rate (₹)</Label>
                  <Input
                    id="rate"
                    type="number"
                    step="0.01"
                    placeholder="0.00"
                    value={newProduct.per_piece_rate}
                    onChange={(e) => setNewProduct({ ...newProduct, per_piece_rate: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="material">Raw Material/Piece (g)</Label>
                  <Input
                    id="material"
                    type="number"
                    step="0.01"
                    placeholder="0.00"
                    value={newProduct.raw_material_per_piece}
                    onChange={(e) => setNewProduct({ ...newProduct, raw_material_per_piece: e.target.value })}
                    required
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <Button type="button" variant="outline" onClick={() => setShowCreateDialog(false)}>
                  Cancel
                </Button>
                <Button type="submit" className="bg-gradient-to-r from-blue-500 to-cyan-600 hover:from-blue-600 hover:to-cyan-700">
                  Create Product
                </Button>
              </div>
            </form>
          </DialogContent>
        </Dialog>
      </div>

      {/* Search and Filter Controls */}
      <div className="flex flex-col sm:flex-row gap-4 p-4 bg-white rounded-lg shadow-sm border">
        <div className="flex-1 relative">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-4 h-4" />
          <Input
            placeholder="Search products by code or name..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="pl-10 pr-4"
          />
          {searchTerm && (
            <button
              onClick={() => setSearchTerm('')}
              className="absolute right-3 top-1/2 transform -translate-y-1/2 text-gray-400 hover:text-gray-600"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
        <Select value={filterType} onValueChange={setFilterType}>
          <SelectTrigger className="w-full sm:w-[180px]">
            <SelectValue placeholder="Filter by type" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Types</SelectItem>
            <SelectItem value="toran">Toran</SelectItem>
            <SelectItem value="akashkandil">Akashkandil</SelectItem>
          </SelectContent>
        </Select>
      </div>

      <div className="flex justify-between items-center text-sm text-gray-600">
        <span>Showing {filteredProducts.length} of {products.length} products</span>
        {(searchTerm || filterType !== 'all') && (
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setSearchTerm('');
              setFilterType('all');
            }}
          >
            Clear Filters
          </Button>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
        {loading ? (
          Array.from({ length: 6 }).map((_, i) => (
            <Card key={i} className="animate-pulse">
              <CardContent className="p-6">
                <div className="h-4 bg-gray-200 rounded w-1/2 mb-4"></div>
                <div className="h-6 bg-gray-200 rounded w-3/4 mb-2"></div>
                <div className="h-4 bg-gray-200 rounded w-1/3"></div>
              </CardContent>
            </Card>
          ))
        ) : filteredProducts.length === 0 ? (
          <div className="col-span-full text-center py-12">
            <Package className="w-12 h-12 text-gray-400 mx-auto mb-4" />
            <h3 className="text-lg font-medium text-gray-900 mb-2">No products found</h3>
            <p className="text-gray-600">
              {searchTerm || filterType !== 'all'
                ? 'Try adjusting your search or filter criteria'
                : 'Start by adding your first product'}
            </p>
          </div>
        ) : (
          filteredProducts.map((product) => (
            <Card key={product.id} className="hover:shadow-lg transition-shadow border-0 shadow-md">
              <CardContent className="p-6">
                <div className="flex justify-between items-start mb-4">
                  <Badge variant={product.type === 'toran' ? 'default' : 'secondary'} className="text-xs">
                    {product.type.toUpperCase()}
                  </Badge>
                  <span className="text-sm font-mono text-gray-500">{product.code}</span>
                </div>
                <h3 className="font-semibold text-gray-900 mb-2">{product.name}</h3>
                <div className="space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-gray-600">Rate per piece:</span>
                    <span className="font-medium flex items-center">
                      <IndianRupee className="w-3 h-3 mr-1" />
                      {product.per_piece_rate}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-600">Raw material:</span>
                    <span className="font-medium">{product.raw_material_per_piece}g</span>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))
        )}
      </div>
    </div>
  );
};

// Main App Component
const MainApp = () => {
  const [activeTab, setActiveTab] = useState('dashboard');
  const { user, logout } = useAuth();

  return (
    <div className="min-h-screen bg-gray-50">
      <div className="border-b bg-white/80 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex justify-between items-center h-16">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-gradient-to-br from-orange-500 to-amber-600 rounded-lg flex items-center justify-center">
                <Factory className="w-5 h-5 text-white" />
              </div>
              <div>
                <h1 className="text-lg font-bold text-gray-900">Industry Management</h1>
                <p className="text-xs text-gray-600">Toran & Akashkandil</p>
              </div>
            </div>
            <div className="flex items-center gap-4">
              <div className="text-right">
                <p className="text-sm font-medium text-gray-900">{user?.username}</p>
                <p className="text-xs text-gray-500 capitalize">{user?.role}</p>
              </div>
              <Button variant="outline" size="sm" onClick={logout}>
                Logout
              </Button>
            </div>
          </div>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid w-full grid-cols-4 bg-white shadow-sm border">
            <TabsTrigger value="dashboard" className="flex items-center gap-2">
              <BarChart3 className="w-4 h-4" />
              Dashboard
            </TabsTrigger>
            <TabsTrigger value="products" className="flex items-center gap-2">
              <Package className="w-4 h-4" />
              Products
            </TabsTrigger>
            <TabsTrigger value="stock" className="flex items-center gap-2">
              <Truck className="w-4 h-4" />
              Stock
            </TabsTrigger>
            <TabsTrigger value="labor" className="flex items-center gap-2">
              <Users className="w-4 h-4" />
              Labor
            </TabsTrigger>
          </TabsList>

          <TabsContent value="dashboard">
            <Dashboard />
          </TabsContent>

          <TabsContent value="products">
            <Products />
          </TabsContent>

          <TabsContent value="stock">
            <StockManagement />
          </TabsContent>

          <TabsContent value="labor">
            <LaborManagement />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
};

// Protected Route Component
const ProtectedRoute = ({ children }) => {
  const { token } = useAuth();
  return token ? children : <Navigate to="/login" replace />;
};

// Main App
function App() {
  return (
    <AuthProvider>
      <Router>
        <div className="App">
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/" element={
              <ProtectedRoute>
                <MainApp />
              </ProtectedRoute>
            } />
          </Routes>
          <Toaster position="top-right" />
        </div>
      </Router>
    </AuthProvider>
  );
}

export default App;