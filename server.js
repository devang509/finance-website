require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const path = require('path');

const app = express();

// Middleware
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(session({
    secret: process.env.SESSION_SECRET || 'supersecretfallback123',
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false, maxAge: 1000 * 60 * 60 * 24 * 7 }
}));
app.use(express.static('public'));

// --- DATABASE MODELS ---
const User = mongoose.model('User', new mongoose.Schema({
    name: String, email: { type: String, unique: true }, password: String,
    income: { type: Number, default: 0 }, familySize: { type: Number, default: 1 }, familyRole: { type: String, default: 'Student' }
}));

const Expense = mongoose.model('Expense', new mongoose.Schema({
    userEmail: String, description: String, amount: Number, date: { type: Date, default: Date.now }
}));

const Investment = mongoose.model('Investment', new mongoose.Schema({
    userEmail: String, description: String, amountInvested: Number, amountReturned: Number, date: { type: Date, default: Date.now }
}));

// Auth Middleware
const requireLogin = (req, res, next) => {
    if (!req.session.user) {
        if (req.path.startsWith('/api/')) return res.status(401).json({ success: false, error: "Not logged in" });
        return res.redirect('/login.html');
    }
    next();
};

// --- ROUTES ---

app.post('/api/signup', async (req, res) => {
    const { name, email, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    try {
        await new User({ name, email, password: hashedPassword }).save();
        res.redirect('/login.html');
    } catch (e) { res.send("Error: Email already exists."); }
});

app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (user && await bcrypt.compare(password, user.password)) {
        req.session.user = { id: user._id, email: user.email, name: user.name };
        res.redirect('/dashboard.html');
    } else {
        res.send("Invalid credentials. <a href='/login.html'>Try again</a>");
    }
});

app.get('/api/logout', (req, res) => {
    req.session.destroy(() => {
        res.redirect('/login.html');
    });
});

app.post('/api/profile', requireLogin, async (req, res) => {
    try {
        await User.findOneAndUpdate(
            { email: req.session.user.email },
            { income: Number(req.body.income), familySize: Number(req.body.familySize), familyRole: req.body.familyRole }
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.post('/api/expenses', requireLogin, async (req, res) => {
    try {
        const newExpense = new Expense({ 
            userEmail: req.session.user.email, 
            description: req.body.description, 
            amount: Number(req.body.amount) 
        });
        await newExpense.save();
        res.json({ success: true, expense: newExpense });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.post('/api/investments', requireLogin, async (req, res) => {
    try {
        const newInv = new Investment({ 
            userEmail: req.session.user.email, 
            description: req.body.description, 
            amountInvested: Number(req.body.amountInvested), 
            amountReturned: Number(req.body.amountReturned) 
        });
        await newInv.save();
        res.json({ success: true, investment: newInv });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.get('/api/data', requireLogin, async (req, res) => {
    try {
        const user = await User.findOne({ email: req.session.user.email });
        const expenses = await Expense.find({ userEmail: req.session.user.email }).sort({ date: -1 });
        const investments = await Investment.find({ userEmail: req.session.user.email }).sort({ date: -1 });
        res.json({ user, expenses, investments });
    } catch (err) {
        res.status(500).json({ error: "Database error" });
    }
});

// 404 Handler
app.use((req, res) => {
    if (req.path.startsWith('/api/')) return res.status(404).json({ success: false, error: "API route not found" });
    res.status(404).send('Page not found');
});

// Start Server
mongoose.connect("mongodb://127.0.0.1:27017/finance").then(() => {
    app.listen(3000, () => console.log('Website running on http://localhost:3000'));
});