
var passport = require('passport');
var GoogleStrategy = require('passport-google-oauth20').Strategy;
var GitHubStrategy = require('passport-github2').Strategy;
var User = require('../models/user');

// Save the logged-in user's ID
passport.serializeUser(function(user, done) {
    done(null, user.id);
});

// Find the user when they return
passport.deserializeUser(async function(id, done) {
    try {
        var user = await User.findById(id);
        done(null, user);
    } catch (err) {
        done(err);
    }
});

// Google login
passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL || 'https://gamezone-bonus.onrender.com/auth/google/callback'
}, async function(accessToken, refreshToken, profile, done) {
    try {
        var user = await User.findOne({ googleId: profile.id });

        if (!user) {
            user = await User.create({
                googleId: profile.id,
                displayName: profile.displayName,
                email: profile.emails && profile.emails[0]
                    ? profile.emails[0].value : ''
            });
        }

        done(null, user);
    } catch (err) {
        done(err);
    }
}));

// GitHub login
passport.use(new GitHubStrategy({
    clientID: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    callbackURL: process.env.GITHUB_CALLBACK_URL || 'https://gamezone-bonus.onrender.com/auth/github/callback',
    scope: ['user:email']
}, async function(accessToken, refreshToken, profile, done) {
    try {
        var user = await User.findOne({ githubId: profile.id });

        if (!user) {
            user = await User.create({
                githubId: profile.id,
                displayName: profile.displayName || profile.username,
                email: profile.emails && profile.emails[0]
                    ? profile.emails[0].value : ''
            });
        }

        done(null, user);
    } catch (err) {
        done(err);
    }
}));

module.exports = passport;